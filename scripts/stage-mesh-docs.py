#!/usr/bin/env python3
"""Stage local, versioned shared-mesh API documentation from a release manifest."""

import argparse
from contextlib import contextmanager
from functools import cache
import hashlib
from html import escape
from html.parser import HTMLParser
from importlib.util import module_from_spec, spec_from_file_location
import json
import os
from pathlib import Path
import posixpath
import re
import shutil
import subprocess
import tempfile
import tomllib
from urllib.parse import unquote, urlsplit


ROOT = Path(__file__).resolve().parent.parent
REPOSITORY_URL = "https://github.com/andymac4182/agentuplink"
FULL_COMMIT = re.compile(r"[0-9a-f]{40}")
RELEASE_ID = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]{0,127}")
STAGE_PAGE_SCHEMA = "2"
SELECTOR_SCHEMA = "2"
MANIFEST_SPEC = spec_from_file_location(
    "mesh_release_manifest", Path(__file__).with_name("mesh-release-manifest.py")
)
if MANIFEST_SPEC is None or MANIFEST_SPEC.loader is None:
    raise RuntimeError("could not load the shared mesh release manifest implementation")
MANIFEST_MODULE = module_from_spec(MANIFEST_SPEC)
MANIFEST_SPEC.loader.exec_module(MANIFEST_MODULE)
REQUIRED_PROFILE_SPECS = MANIFEST_MODULE.REQUIRED_PROFILE_SPECS
SOURCE_LINKS = (
    ("Shared mesh guide", "docs/shared-mesh.md"),
    ("Reusable crate guide", "docs/reusable-crates.md"),
    ("Cache guide", "crates/mesh-cache/README.md"),
    ("Distributed cache guide", "crates/mesh-cache-distributed/README.md"),
    ("Cache examples guide", "crates/mesh-cache-distributed/examples/README.md"),
    ("Coordination guide", "crates/mesh-coordination/README.md"),
    ("Minimal cache example", "crates/mesh-cache-distributed/examples/minimal.rs"),
    ("Custom store example", "crates/mesh-cache-distributed/examples/custom_store.rs"),
    ("Disk tier example", "crates/mesh-cache-distributed/examples/disk_tier.rs"),
    ("Disposable Redis example", "crates/mesh-cache-distributed/examples/redis.rs"),
    ("Coordinated Redis example", "crates/mesh-cache-distributed/examples/redis_singleflight.rs"),
    ("Complete cache stack example", "crates/mesh-cache-distributed/examples/cache_stack_qualification.rs"),
    ("HTTP/2 example guide", "crates/mesh-transport/examples/README.md"),
    ("Authenticated HTTP/2 example", "crates/mesh-transport/examples/authenticated_http2.rs"),
    ("mesh-cache feature manifest", "crates/mesh-cache/Cargo.toml"),
    ("mesh-transport feature manifest", "crates/mesh-transport/Cargo.toml"),
)


class StageError(ValueError):
    """An invalid candidate or documentation staging tree."""


def git(repository, *args):
    try:
        result = subprocess.run(
            ["git", "-C", str(repository), *args],
            check=True,
            capture_output=True,
        )
    except subprocess.CalledProcessError as error:
        detail = error.stderr.decode(errors="replace").strip()
        raise StageError(detail or f"git {' '.join(args)} failed") from error
    return result.stdout


def commit_id(repository, value):
    if not isinstance(value, str) or not FULL_COMMIT.fullmatch(value):
        raise StageError("expected a full immutable Git commit")
    resolved = git(repository, "rev-parse", "--verify", f"{value}^{{commit}}").decode().strip()
    if resolved != value:
        raise StageError(f"{value} is not the ID of a commit")
    return value


def committed_file(repository, commit, path, reader=None):
    reader = reader or MANIFEST_MODULE.RepositoryReader(repository)
    return reader.committed_files(commit, (path,))[path]


def committed_source_identities(repository, commit, reader=None):
    snapshot = MANIFEST_MODULE.source_snapshot(repository, commit, reader)
    return snapshot["packages"], snapshot["patches"], snapshot["manifest"], snapshot["root"]


def validate_manifest(repository, data, require_current_sources=True, reader=None):
    reader = reader or MANIFEST_MODULE.RepositoryReader(repository)
    try:
        manifest = json.loads(data)
    except (json.JSONDecodeError, UnicodeDecodeError) as error:
        raise StageError(f"release manifest is not valid JSON: {error}") from error
    if not isinstance(manifest, dict) or manifest.get("schema") != 1:
        raise StageError("unsupported shared-mesh release manifest schema")
    release = manifest.get("release")
    if not isinstance(release, str) or not RELEASE_ID.fullmatch(release):
        raise StageError("release manifest has an invalid release identifier")
    candidate = reader.validate_commit(manifest.get("source_commit"))
    packages = manifest.get("packages")
    patches = manifest.get("protocol_patches")
    if not isinstance(packages, dict) or not isinstance(patches, dict):
        raise StageError("release manifest is missing package or protocol patch identities")
    candidate_source = MANIFEST_MODULE.source_snapshot(repository, candidate, reader)
    candidate_packages = candidate_source["packages"]
    candidate_patches = candidate_source["patches"]
    if manifest.get("workspace_manifest_sha256") != candidate_source["manifest_sha256"]:
        raise StageError("release manifest workspace digest differs from the candidate")
    if set(packages) != set(candidate_packages) or set(patches) != set(candidate_patches):
        raise StageError("release manifest package or protocol patch set differs from the committed workspace")
    for name, expected in candidate_packages.items():
        if packages[name] != expected:
            raise StageError(f"release manifest package identity differs for {name}")
    for name, expected in candidate_patches.items():
        if patches[name] != expected:
            raise StageError(f"release manifest protocol patch differs for {name}")

    if manifest.get("workspace_lock_sha256") != candidate_source["lock_sha256"]:
        raise StageError("release manifest lock digest differs from the candidate")

    previous = manifest.get("previous")
    if not isinstance(previous, dict):
        raise StageError("release manifest must identify the previous supported release")
    previous_release = previous.get("release")
    previous_commit = reader.validate_commit(previous.get("source_commit"))
    if (
        not isinstance(previous_release, str)
        or not RELEASE_ID.fullmatch(previous_release)
        or previous_release == release
        or previous_commit == candidate
    ):
        raise StageError("previous release identity must be distinct from the candidate")
    try:
        reader.is_ancestor(previous_commit, candidate)
    except (StageError, subprocess.CalledProcessError) as error:
        raise StageError("previous supported release must be an ancestor of the candidate") from error
    previous_source = MANIFEST_MODULE.source_snapshot(repository, previous_commit, reader)
    previous_packages = previous_source["packages"]
    previous_patches = previous_source["patches"]
    if set(previous_packages) != set(candidate_packages):
        raise StageError("predecessor and candidate package inventories differ")
    if set(previous_patches) != set(candidate_patches):
        raise StageError("predecessor and candidate protocol patch inventories differ")
    if previous.get("packages") != previous_packages:
        raise StageError("release manifest predecessor package snapshot differs from its source commit")
    if previous.get("protocol_patches") != previous_patches:
        raise StageError("release manifest predecessor protocol patches differ from their source commit")
    notes = manifest.get("notes")
    if not isinstance(notes, dict) or not isinstance(notes.get("path"), str):
        raise StageError("release manifest is missing committed release notes")
    note_path = notes["path"]
    if not note_path.startswith("docs/") or ".." in Path(note_path).parts:
        raise StageError("release notes must be a committed path under docs/")
    note_data = committed_file(repository, candidate, note_path, reader)
    if hashlib.sha256(note_data).hexdigest() != notes.get("sha256"):
        raise StageError("release notes digest differs from the candidate")

    compatibility = manifest.get("compatibility")
    profiles = compatibility.get("profiles") if isinstance(compatibility, dict) else None
    if (
        not isinstance(compatibility, dict)
        or not str(compatibility.get("toolchain", "")).startswith("rustc 1.95.0")
    ):
        raise StageError("release manifest lacks the required Rust 1.95 consumer profiles")
    defaults = MANIFEST_MODULE.checked_profile_defaults(profiles, candidate_source["package_manifests"])
    benchmark = manifest.get("benchmark")
    if (
        not isinstance(benchmark, dict)
        or not isinstance(benchmark.get("samples"), int)
        or isinstance(benchmark.get("samples"), bool)
        or benchmark["samples"] < 1
    ):
        raise StageError("release manifest lacks candidate benchmark samples")

    if require_current_sources:
        reader.committed_files(candidate, tuple(path for _, path in SOURCE_LINKS))
    return manifest, defaults


def safe_package_doc_name(name):
    if not isinstance(name, str) or not re.fullmatch(r"[A-Za-z0-9_-]+", name):
        raise StageError(f"invalid package name {name!r}")
    return name.replace("-", "_")


def render_release_options(releases, prefix, selected):
    options = []
    for release in releases:
        path = f"{prefix}{release}/index.html"
        selected_attr = " selected" if release == selected else ""
        options.append(
            f'<option value="{escape(path, quote=True)}"{selected_attr}>'
            f"{escape(release)}</option>"
        )
    return "\n".join(options)


def package_rows(manifest):
    rows = []
    for name, package in sorted(manifest["packages"].items()):
        name = package.get("package_name", name)
        doc_name = safe_package_doc_name(name)
        rows.append(
            "<tr>"
            f"<th scope=\"row\"><a href=\"api/{escape(doc_name, quote=True)}/index.html\">"
            f"{escape(name)}</a></th>"
            f"<td>{escape(package['version'])}</td>"
            f"<td>{escape(package['rust_version'])}</td>"
            f"<td>{escape(package['group'])}</td>"
            "</tr>"
        )
    return "\n".join(rows)


def profile_rows(manifest, feature_defaults):
    rows = []
    for name, (package, _, _) in REQUIRED_PROFILE_SPECS.items():
        profile = manifest["compatibility"]["profiles"][name]
        defaults = feature_defaults[package] if profile["default_features"] else []
        rows.append(
            "<tr>"
            f"<th scope=\"row\">{escape(name)}</th>"
            f"<td><code>{escape(package)}</code></td>"
            f"<td><code>{escape(json.dumps(defaults))}</code></td>"
            f"<td><code>{escape(json.dumps(profile['features']))}</code></td>"
            "</tr>"
        )
    return "\n".join(rows)


def migration_rows(manifest):
    rows = []
    old_packages = manifest["previous"]["packages"]
    for name, package in sorted(manifest["packages"].items()):
        old_version = old_packages.get(name, {}).get("version", "not present")
        current_version = package["version"]
        change = "unchanged" if old_version == current_version else "version changed"
        rows.append(
            "<tr>"
            f"<th scope=\"row\">{escape(name)}</th>"
            f"<td>{escape(str(old_version))}</td>"
            f"<td>{escape(current_version)}</td>"
            f"<td>{escape(change)}</td>"
            "</tr>"
        )
    return "\n".join(rows)


def render_version_page(manifest, feature_defaults):
    release = manifest["release"]
    source_commit = manifest["source_commit"]
    source_items = []
    for title, path in SOURCE_LINKS:
        url = f"{REPOSITORY_URL}/blob/{source_commit}/{path}"
        source_items.append(f'<li><a href="{escape(url, quote=True)}">{escape(title)}</a></li>')
    previous = manifest["previous"]
    previous_url = f"{REPOSITORY_URL}/tree/{previous['source_commit']}"
    notes_url = f"{REPOSITORY_URL}/blob/{source_commit}/{manifest['notes']['path']}"
    return f'''<!doctype html>
<html lang="en">
<meta name="mesh-doc-stage-schema" content="{STAGE_PAGE_SCHEMA}">
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Shared mesh API {escape(release)}</title>
<main>
  <p><a href="../../staging.html">Browse staged versions</a></p>
  <h1>Shared mesh API {escape(release)}</h1>
  <p>Source commit: <code>{escape(source_commit)}</code></p>
  <p>Minimum Rust version is recorded per crate. The set is tied to the
  machine-readable release manifest and the committed candidate. Every package
  in this manifest has <code>publish = false</code>; this local Git source stage
  does not establish a registry publication or hosted release.</p>
  <h2>Crates</h2>
  <table><thead><tr><th>Crate API</th><th>Version</th><th>Rust</th><th>Manifest group</th></tr></thead>
  <tbody>{package_rows(manifest)}</tbody></table>
  <h2>Required Rust 1.95 consumer profiles</h2>
  <p>The #380 manifest records these Rust 1.95 consumer configurations for
  the unpublished Git-source crates.
  Default feature names come from the committed Cargo manifests; explicit
  feature names come from the compatibility profile.</p>
  <table><thead><tr><th>Profile</th><th>Package</th><th>Enabled defaults</th><th>Explicit features</th></tr></thead>
  <tbody>{profile_rows(manifest, feature_defaults)}</tbody></table>
  <p>The cache minimal profile has no defaults or explicit features. The
  HTTP/2-only profile disables defaults and enables only <code>http2</code>;
  the separate HTTP/3 profile enables only <code>http3</code>.</p>
  <h2>Ownership, deadlines, resources and trust</h2>
  <p>The guides describe caller-owned authorization and identity policy, bounded
  storage and work, cancellation behavior, absolute deadlines, and how uncertain
  mutations must be reconciled before retry. Each link below points to a file
  at this exact source commit.</p>
  <ul>{''.join(source_items)}</ul>
  <h2>Package versions against the manifest predecessor</h2>
  <p>Predecessor label <code>{escape(previous['release'])}</code> points to
  <a href="{escape(previous_url, quote=True)}"><code>{escape(previous['source_commit'])}</code></a>.
  The label is supplied by the manifest and is not evidence of a published
  release. This table reports package-version changes only; it does not infer
  source compatibility or API migrations.</p>
  <table><thead><tr><th>Crate</th><th>Predecessor</th><th>Candidate</th><th>Manifest change</th></tr></thead>
  <tbody>{migration_rows(manifest)}</tbody></table>
  <h2>Candidate notes</h2>
  <p><a href="{escape(notes_url, quote=True)}">Manifest notes pinned to this candidate</a>.
  They may include migration instructions when the compatibility review requires them.</p>
  <p>Manifest schema {manifest['schema']}; the manifest reports {manifest['benchmark']['samples']} benchmark samples.</p>
</main>
</html>
'''


def render_staging_page(releases, selected):
    options = render_release_options(releases, "versions/", selected)
    return f'''<!doctype html>
<html lang="en">
<meta name="mesh-doc-selector-schema" content="{SELECTOR_SCHEMA}">
<meta name="mesh-doc-selected-release" content="{escape(selected, quote=True)}">
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Shared mesh documentation staging</title>
<main>
  <h1>Shared mesh documentation staging</h1>
  <p>This selector is for local Git-source review. It lists staged release labels
  in lexical order and selects the label staged by the latest successful run.</p>
  <label for="mesh-version-selector">Version</label>
  <select id="mesh-version-selector" onchange="location.assign(this.value)">
{options}
  </select>
</main>
</html>
'''


# Cargo 1.95 --no-deps emits these unresolved links in documentation
# inherited from dependency traits. Resolve only the observed Rust paths.
INHERITED_LINKS = {
    "dispatcher#setting-the-default-subscriber": ("tracing", "dispatcher/index.html#setting-the-default-subscriber"),
    "super::Subscriber": ("tracing", "trait.Subscriber.html"),
    "super::Span::current()": ("tracing", "struct.Span.html#method.current"),
    "crate::Span": ("tracing", "struct.Span.html"),
    "AsyncWrite::poll_write": ("tokio", "io/trait.AsyncWrite.html#tymethod.poll_write"),
    "AsyncWrite::poll_write_vectored": ("tokio", "io/trait.AsyncWrite.html#method.poll_write_vectored"),
    "AsyncWriteExt::write": ("tokio", "io/trait.AsyncWriteExt.html#method.write"),
}


def dependency_links(lock):
    packages = tomllib.loads(lock.decode("utf-8")).get("package", [])
    for reference, (crate, item) in INHERITED_LINKS.items():
        versions = {p["version"] for p in packages if p["name"] == crate}
        if len(versions) == 1:
            version, = versions
            if MANIFEST_MODULE.SEMVER.fullmatch(version):
                yield reference, f"https://docs.rs/{crate}/{version}/{crate}/{item}"


def readme_links(reader, commit, package, page):
    """Resolve links embedded by include_str! relative to their committed README."""
    readme = f"crates/{package}/README.md"
    if readme not in {path for _, path in SOURCE_LINKS}:
        return
    contents = reader.committed_files(commit, [readme])[readme].decode("utf-8")
    for href in sorted(set(re.findall(r"\]\(([\w./-]+(?:#[\w-]+)?)\)", contents))):
        if f'href="{href}"' not in page:
            continue
        relative, separator, fragment = href.partition("#")
        path = posixpath.normpath(posixpath.join(posixpath.dirname(readme), relative))
        if not path.startswith(("crates/", "tests/")):
            raise StageError(f"README link outside supported source roots: {href}")
        if posixpath.splitext(path)[1]:
            reader.committed_files(commit, [path])
            kind = "blob"
        else:
            reader.tree_ids(commit, [path])
            kind = "tree"
        yield href, f"{REPOSITORY_URL}/{kind}/{commit}/{path}{separator}{fragment}"


def omit_empty_implementors(api, page, text):
    # Rustdoc references an optional implementation list even for traits
    # with no implementors. Keep existing lists and all other script tags.
    path = page.relative_to(api)
    prefix = "../" * (len(path.parts) - 1)
    empty = '<div id="implementors-list"></div>'
    optional = re.compile(
        re.escape(empty) + r'<script src="(' + re.escape(prefix + "trait.impl/" + path.parts[0] + "/")
        + r'(?:\w+/)*' + re.escape(page.stem + ".js") + r')" async></script>'
    )
    return optional.sub(lambda m: m[0] if (page.parent / m[1]).exists() else empty, text)


def prepare_rustdoc(api, manifest, reader):
    """Adapt a staged copy of Cargo's multi-crate output, leaving the input intact."""
    commit = manifest["source_commit"]
    packages = {
        safe_package_doc_name(package.get("package_name", name)): name
        for name, package in sorted(manifest["packages"].items())
    }
    index = api / "index.html"
    if not index.exists() and (api / "help.html").is_file():
        links = "".join(
            f'<li><a href="{key}/index.html">{escape(manifest["packages"][name].get("package_name", name))}</a></li>'
            for key, name in packages.items()
        )
        index.write_text(
            '<!doctype html><html lang="en"><meta charset="utf-8"><title>Shared mesh API</title>'
            '<main><a href="../index.html">Version and migration notes</a>'
            f'<h1>Crate documentation</h1><ul>{links}</ul></main></html>\n', encoding="utf-8",
        )
    inherited = dict(dependency_links(reader.committed_files(commit, ["Cargo.lock"])["Cargo.lock"]))
    for page in api.rglob("*.html"):
        original = page.read_text(encoding="utf-8")
        if '<meta name="generator" content="rustdoc">' not in original:
            continue
        text = original
        if page.name == "index.html" and page.parent.parent == api and page.parent.name in packages:
            for source, url in readme_links(reader, commit, packages[page.parent.name], text):
                text = text.replace(f'href="{source}"', f'href="{url}"')
        for source in INHERITED_LINKS:
            old = f'href="{source}"'
            if old in text:
                if source not in inherited:
                    raise StageError(f"no unique locked dependency for Rustdoc link: {source}")
                text = text.replace(old, f'href="{inherited[source]}"')

        if page.name.startswith("trait."):
            text = omit_empty_implementors(api, page, text)
        if text != original:
            page.write_text(text, encoding="utf-8")


def copy_rustdoc(source, destination, manifest, reader):
    if source.is_symlink() or not source.is_dir():
        raise StageError(f"rustdoc output directory does not exist: {source}")
    for name, package in manifest["packages"].items():
        page = source / safe_package_doc_name(package.get("package_name", name)) / "index.html"
        if not page.is_file():
            raise StageError(f"rustdoc output is missing {page.relative_to(source)}")
    for path in source.rglob("*"):
        if path.is_symlink():
            raise StageError("rustdoc output must not contain symlinks")
    shutil.copytree(source, destination, symlinks=False)
    prepare_rustdoc(destination, manifest, reader)


def file_digest(path):
    digest = hashlib.sha256()
    with path.open("rb") as source:
        for chunk in iter(lambda: source.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def directory_digest(path):
    digest = hashlib.sha256()
    for file in sorted(item for item in path.rglob("*") if item.is_file()):
        if file.is_symlink():
            raise StageError("staged documentation must not contain symlinks")
        digest.update(file.relative_to(path).as_posix().encode())
        digest.update(b"\0")
        digest.update(file_digest(file).encode())
        digest.update(b"\0")
    return digest.hexdigest()


class HtmlReferences(HTMLParser):
    def __init__(self):
        super().__init__(convert_charrefs=True)
        self.references = []
        self.anchors = set()
        self.rustdoc = False
        self.options = []
        self.selected_options = []
        self.stage_schema = None
        self.selector_schema = None
        self.selected_release = None

    def handle_starttag(self, tag, attrs):
        values = dict(attrs)
        if tag == "meta" and values.get("name") == "generator" and values.get("content") == "rustdoc":
            self.rustdoc = True
        if tag == "meta" and values.get("name") == "mesh-doc-stage-schema":
            self.stage_schema = values.get("content")
        elif tag == "meta" and values.get("name") == "mesh-doc-selector-schema":
            self.selector_schema = values.get("content")
        elif tag == "meta" and values.get("name") == "mesh-doc-selected-release":
            self.selected_release = values.get("content")
        for name in ("id", "name"):
            if name in values:
                self.anchors.add(values[name])
        for name in ("href", "src"):
            if name in values:
                self.references.append((values[name], name))
        if tag == "option" and "value" in values:
            self.options.append(values["value"])
            if "selected" in values:
                self.selected_options.append(values["value"])
            self.references.append((values["value"], "option"))


def html_info(path):
    parser = HtmlReferences()
    parser.feed(path.read_text(encoding="utf-8"))
    parser.close()
    return parser


def has_anchor(page, info, fragment):
    # Rustdoc percent-encodes some generated impl IDs in both attributes.
    decoded = unquote(fragment)
    if fragment in info.anchors or decoded in info.anchors:
        return True
    # Source pages use JavaScript to select a range of numbered line IDs.
    if info.rustdoc and page.name.endswith(".rs.html") and re.fullmatch(r"[0-9]+-[0-9]+", decoded):
        start, end = decoded.split("-")
        return start in info.anchors and end in info.anchors and int(start) <= int(end)
    return False


def verify_local_links(output):
    root = output.resolve()
    pages = {path: html_info(path) for path in sorted(root.rglob("*.html"))}

    # Resolve each path once per check. Rustdoc links many fragments to the
    # same source page, and a later --check must notice any file changes.
    @cache
    def local_file(path):
        target = path.resolve()
        if target.is_dir():
            target = (target / "index.html").resolve()
        if not target.is_relative_to(root):
            raise StageError(f"local documentation link escapes staging output: {path}")
        return target if target.is_file() else None

    for page, content in pages.items():
        for reference, _ in content.references:
            if content.rustdoc and re.match(r"^\w+::", reference):
                raise StageError(f"unresolved Rustdoc path: {page.relative_to(root)}: {reference}")
            parts = urlsplit(reference)
            if parts.scheme or parts.netloc:
                continue
            target = local_file(page.parent / unquote(parts.path) if parts.path else page)
            if target is None:
                raise StageError(f"broken local documentation link: {page.relative_to(root)}: {reference}")
            if parts.fragment and target.suffix.lower() == ".html" and (
                target not in pages or not has_anchor(target, pages[target], parts.fragment)
            ):
                raise StageError(f"broken local documentation anchor: {page.relative_to(root)}: {reference}")


def verify_version_source_links(repository, page, manifest, reader=None):
    commit = manifest["source_commit"]
    previous_commit = manifest["previous"]["source_commit"]
    repository_path = urlsplit(REPOSITORY_URL).path
    content = html_info(page)
    blob_prefix = f"{repository_path}/blob/"
    tree_prefix = f"{repository_path}/tree/"
    blob_links = 0
    source_paths = []
    for reference, _ in content.references:
        parts = urlsplit(reference)
        if parts.netloc != "github.com":
            continue
        if parts.path.startswith(blob_prefix):
            blob_links += 1
            expected_blob = f"{blob_prefix}{commit}/"
            if not parts.path.startswith(expected_blob):
                raise StageError(f"version source link is not bound to its manifest commit: {page}: {reference}")
            source_path = unquote(parts.path[len(expected_blob):])
            if not source_path or source_path.startswith("/") or ".." in Path(source_path).parts:
                raise StageError(f"version source link has an invalid path: {page}: {reference}")
            source_paths.append(source_path)
        elif parts.path.startswith(tree_prefix):
            expected_tree = f"{tree_prefix}{previous_commit}"
            if parts.path != expected_tree and not parts.path.startswith(f"{expected_tree}/"):
                raise StageError(
                    f"version predecessor link is not bound to its manifest commit: {page}: {reference}"
                )
    if not blob_links:
        raise StageError(f"version page has no immutable source links: {page}")
    (reader or MANIFEST_MODULE.RepositoryReader(repository)).committed_files(commit, source_paths)


def release_dirs(output):
    versions = output / "versions"
    if not versions.is_dir():
        return []
    found = []
    for entry in sorted(versions.iterdir(), key=lambda path: path.name):
        if not entry.is_dir() or not RELEASE_ID.fullmatch(entry.name):
            continue
        manifest_path = entry / "release-manifest.json"
        if not manifest_path.is_file():
            raise StageError(f"version directory is missing its manifest: {entry}")
        try:
            manifest = json.loads(manifest_path.read_bytes())
        except (OSError, json.JSONDecodeError) as error:
            raise StageError(f"invalid staged release manifest: {manifest_path}") from error
        if (
            not isinstance(manifest, dict)
            or manifest.get("release") != entry.name
            or not FULL_COMMIT.fullmatch(str(manifest.get("source_commit", "")))
        ):
            raise StageError(f"staged version identity does not match its directory: {entry}")
        if not (entry / "index.html").is_file():
            raise StageError(f"version directory is missing index.html: {entry}")
        found.append(entry.name)
    return found


def verify_stage(repository, output, reader=None):
    reader = reader or MANIFEST_MODULE.RepositoryReader(repository)
    if not output.is_dir():
        raise StageError(f"staging output does not exist: {output}")
    releases = release_dirs(output)
    if not releases:
        raise StageError("staging output contains no versioned documentation")
    selector = output / "staging.html"
    if not selector.is_file():
        raise StageError("staging output is missing staging.html")
    selector_info = html_info(selector)
    options = selector_info.options
    expected = {f"versions/{release}/index.html" for release in releases}
    if set(options) != expected or len(options) != len(expected):
        raise StageError("version selector does not resolve exactly to the staged versions")
    selected = selector_info.selected_options
    if len(selected) != 1 or selected[0] not in expected:
        raise StageError("version selector must select exactly one staged version")
    if selector_info.selector_schema == SELECTOR_SCHEMA:
        selected_release = selector_info.selected_release
        if (
            not isinstance(selected_release, str)
            or selected_release not in releases
            or selected[0] != f"versions/{selected_release}/index.html"
        ):
            raise StageError("selected version differs from the staged selector release")
    elif selector_info.selector_schema is not None:
        raise StageError("unsupported version selector schema")

    for release in releases:
        directory = output / "versions" / release
        manifest, feature_defaults = validate_manifest(
            repository,
            (directory / "release-manifest.json").read_bytes(),
            require_current_sources=False,
            reader=reader,
        )
        if manifest["release"] != release:
            raise StageError(f"staged release identity differs from its directory: {directory}")
        version_page = directory / "index.html"
        verify_version_source_links(repository, version_page, manifest, reader)
        page_info = html_info(version_page)
        if page_info.stage_schema == STAGE_PAGE_SCHEMA:
            if version_page.read_text(encoding="utf-8") != render_version_page(manifest, feature_defaults):
                raise StageError(f"staged version page differs from its immutable manifest: {version_page}")
        elif page_info.stage_schema is not None:
            raise StageError(f"unsupported staged version page schema: {version_page}")
        for name, package in manifest["packages"].items():
            page = directory / "api" / safe_package_doc_name(package.get("package_name", name)) / "index.html"
            if not page.is_file():
                raise StageError(f"staged API documentation is missing {page.relative_to(output)}")
        page_refs = html_info(version_page).references
        for name, package in manifest["packages"].items():
            doc_name = safe_package_doc_name(package.get("package_name", name))
            expected_href = f"api/{doc_name}/index.html"
            if not any(reference == expected_href for reference, _ in page_refs):
                raise StageError(f"version page does not link the {name} API")
    verify_local_links(output)


def stage(repository, manifest_data, rustdoc, output):
    reader = MANIFEST_MODULE.RepositoryReader(repository)
    manifest, feature_defaults = validate_manifest(repository, manifest_data, reader=reader)
    candidate = manifest["source_commit"]
    head = git(repository, "rev-parse", "HEAD").decode().strip()
    if head != candidate:
        raise StageError("candidate identity must equal committed HEAD before staging")
    if git(repository, "status", "--porcelain", "--untracked-files=all").strip():
        raise StageError("candidate worktree must be clean before staging")
    try:
        output.resolve().relative_to(repository.resolve())
    except ValueError:
        pass
    else:
        raise StageError("keep staged documentation outside the candidate worktree")

    output.mkdir(parents=True, exist_ok=True)
    with staging_lock(output) as scratch:
        return install_stage(
            repository, manifest_data, rustdoc, output, manifest, feature_defaults, scratch, reader
        )


@contextmanager
def staging_lock(output):
    lock = output / ".staging-lock"
    try:
        lock.mkdir()
    except FileExistsError as error:
        raise StageError("another documentation stage owns this directory") from error
    try:
        yield lock
    finally:
        (lock / "selector").unlink(missing_ok=True)
        lock.rmdir()


def install_stage(repository, manifest_data, rustdoc, output, manifest, feature_defaults, scratch, reader=None):
    versions = output / "versions"
    versions.mkdir(exist_ok=True)
    release = manifest["release"]
    destination = versions / release
    selector = output / "staging.html"
    if versions.is_symlink() or destination.is_symlink() or selector.is_symlink():
        raise StageError("staged version and selector paths must be local files")
    previous_selector = selector.read_bytes() if selector.exists() else None
    temporary = Path(tempfile.mkdtemp(prefix=f".{release}-", dir=versions))
    selector_update = scratch / "selector"
    installed = False
    try:
        (temporary / "release-manifest.json").write_bytes(manifest_data)
        copy_rustdoc(rustdoc, temporary / "api", manifest, reader)
        (temporary / "index.html").write_text(
            render_version_page(manifest, feature_defaults), encoding="utf-8"
        )
        if destination.exists():
            old_manifest_path = destination / "release-manifest.json"
            if not old_manifest_path.is_file() or old_manifest_path.read_bytes() != manifest_data:
                raise StageError("refusing to replace a version directory with different release identity")
            if directory_digest(destination) != directory_digest(temporary):
                raise StageError("refusing to mutate an existing versioned documentation directory")
        else:
            os.replace(temporary, destination)
            installed = True
        selector_update.write_text(render_staging_page(release_dirs(output), release), encoding="utf-8")
        os.replace(selector_update, selector)
        try:
            verify_stage(repository, output, reader)
        except BaseException:
            if previous_selector is None:
                selector.unlink()
            else:
                selector_update.write_bytes(previous_selector)
                os.replace(selector_update, selector)
            raise
    except BaseException:
        if installed:
            shutil.rmtree(destination)
        raise
    finally:
        if temporary.exists():
            shutil.rmtree(temporary)
    return destination


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--repository", type=Path, default=ROOT)
    parser.add_argument("--manifest", type=Path, help="verified #380 mesh release manifest")
    parser.add_argument("--rustdoc", type=Path, help="complete rustdoc output for the candidate")
    parser.add_argument("--output", type=Path, required=True, help="local staging directory outside the repository")
    parser.add_argument("--check", action="store_true", help="verify an existing local staging directory")
    args = parser.parse_args()
    repository = args.repository.resolve()
    output = args.output.resolve()
    try:
        if args.check:
            if args.manifest is not None or args.rustdoc is not None:
                raise StageError("--check does not accept --manifest or --rustdoc")
            verify_stage(repository, output)
        else:
            if args.manifest is None or args.rustdoc is None:
                raise StageError("staging requires --manifest and --rustdoc")
            destination = stage(repository, args.manifest.read_bytes(), args.rustdoc.resolve(), output)
            print(f"Staged local documentation at {destination}")
    except (KeyError, OSError, TypeError, ValueError, subprocess.CalledProcessError) as error:
        raise SystemExit(f"Mesh documentation staging: {error}") from error


if __name__ == "__main__":
    main()
