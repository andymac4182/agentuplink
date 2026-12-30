//! What input can leave behind after interruption. Supervision and lease
//! acquisition share one declaration because the backend cannot confirm
//! that prior input has cleared, even across reconnects.

use crate::operation::Operation;

/// Input state that may remain asserted or partially applied on the target OS
/// session, and that the device cannot establish as cleared.
///
/// The type records a declaration, never a repair or a claim that a residue is
/// present. It has no difference, `clear` or `observe` operation. The pinned
/// backend has no reliable all-clear and no read in the allowlisted profile
/// reports held input, so a later lease holder must not infer safety from a
/// new supervisor, a reconnect, or an empty device-side lease table.
#[derive(Clone, Copy, Debug, Default, Eq, Hash, PartialEq)]
pub struct DesktopResidue {
    pointer_button: bool,
    key_held: bool,
    partial_effect: bool,
}

impl DesktopResidue {
    /// Nothing unobservable is declared.
    ///
    /// **Not the same as "the desktop is unchanged."** A completed click
    /// changes the desktop but leaves no residue, because the change is the
    /// consumer's intended effect rather than input left asserted.
    pub const NONE: Self = Self {
        pointer_button: false,
        key_held: false,
        partial_effect: false,
    };

    /// A pointer button may still be down.
    pub const POINTER_BUTTON: Self = Self {
        pointer_button: true,
        ..Self::NONE
    };

    /// A key or modifier may still be held.
    pub const KEY_HELD: Self = Self {
        key_held: true,
        ..Self::NONE
    };

    /// An effect may have been applied in part: some text typed, some scroll
    /// delta delivered, or a drag carried part of the way.
    pub const PARTIAL_EFFECT: Self = Self {
        partial_effect: true,
        ..Self::NONE
    };

    /// Union two declarations of possible residue.
    #[must_use]
    pub const fn union(self, other: Self) -> Self {
        Self {
            pointer_button: self.pointer_button || other.pointer_button,
            key_held: self.key_held || other.key_held,
            partial_effect: self.partial_effect || other.partial_effect,
        }
    }

    /// Whether this declares nothing at all.
    #[must_use]
    pub const fn is_empty(self) -> bool {
        !self.pointer_button && !self.key_held && !self.partial_effect
    }

    /// Whether a pointer button may still be down.
    #[must_use]
    pub const fn pointer_button_may_be_down(self) -> bool {
        self.pointer_button
    }

    /// Whether a key or modifier may still be held.
    #[must_use]
    pub const fn key_may_be_held(self) -> bool {
        self.key_held
    }

    /// Whether an effect may have been applied only in part.
    #[must_use]
    pub const fn effect_may_be_partial(self) -> bool {
        self.partial_effect
    }
}

/// What an interruption of this operation may have left on the target that
/// this device cannot see.
///
/// The four read-only operations synthesise no input at all, so an
/// interruption of one cannot leave any, and each declares
/// [`DesktopResidue::NONE`]. **A read that manufactured a residue would make
/// the declaration meaningless** — if everything declares everything, a
/// consumer learns nothing from being told.
///
/// # [`Operation::Move`] is the input operation that declares nothing
///
/// It asserts no button and no key, and its entire effect *is* the pointer
/// position — which `cursor_position` reports. So a `move` interrupted
/// half-way leaves the pointer somewhere the device can simply go and read.
/// It is the one place the profile's read surface actually covers an input
/// operation, and carrying it in the map rather than special-casing "input"
/// is what keeps this from being `mutates_target` under another name.
///
/// **The counter-argument, recorded rather than dismissed:** a `move` across a
/// desktop that *already* has a button down is a drag, so a move can have an
/// effect far beyond its position. That effect is attributable to the prior
/// residue, not to the move, which is exactly why the prior residue must be
/// declared — and it is the strongest reason this row could not be closed with
/// a prose note.
///
/// **And that argument is only contained because [`RESTART_RESIDUE`] is the
/// fold over the whole of [`Operation::INPUT`].** A restart during an in-flight
/// `move` still declares `POINTER_BUTTON`, contributed by
/// [`Operation::Click`] and [`Operation::Drag`], so the empty answer here is
/// never the one a consumer acts on. If `docs/tasks.md` M5-C09a ever narrows
/// the declaration to the operation *actually* in flight, this arm must stop
/// being empty: at that point `move` has to declare that a **prior** residue
/// is un-cleared, or the narrowing reintroduces exactly the silence this row
/// closed.
#[must_use]
pub const fn interruption_residue(operation: Operation) -> DesktopResidue {
    match operation {
        // Reads. No input is synthesised, so an interruption leaves none.
        Operation::Describe
        | Operation::Capture
        | Operation::ScreenInfo
        | Operation::CursorPosition => DesktopResidue::NONE,
        // See this function's own documentation: the pointer's position is
        // the whole effect, and the profile can read it.
        Operation::Move => DesktopResidue::NONE,
        // A press whose matching release the backend may not have reached.
        // `double_click` is one dispatch with two click effects, which makes
        // its interior strictly more interruptible, not less.
        Operation::Click | Operation::DoubleClick => DesktopResidue::POINTER_BUTTON,
        // Both, and the only operation that carries both: a drag is a press,
        // a traversal and a release, so it can end with the button down *and*
        // the gesture carried part of the way.
        Operation::Drag => DesktopResidue::POINTER_BUTTON.union(DesktopResidue::PARTIAL_EFFECT),
        // Discrete deltas, some of which may have been delivered. Nothing is
        // left asserted, and nothing reads how far it got.
        Operation::Scroll => DesktopResidue::PARTIAL_EFFECT,
        // A prefix of the string may have been typed. **Which prefix is not
        // recorded, here or anywhere**: the payload is keystrokes and
        // `crate::schema::Keystrokes` keeps it out of every diagnostic. The
        // declaration is that *some* prefix may exist, never what it was.
        Operation::TypeText => DesktopResidue::PARTIAL_EFFECT,
        // A key or chord whose release the backend may not have reached. Kept
        // distinct from `POINTER_BUTTON` because the two are cleared by
        // different things and inherited differently: a held modifier
        // re-interprets every later keystroke, a held button every later move.
        Operation::PressKey | Operation::Hotkey => DesktopResidue::KEY_HELD,
    }
}

/// The residue a restart declares, folded from [`interruption_residue`] over
/// every operation that synthesises input.
///
/// **Conservative on purpose, and derived rather than restated.** This device
/// does not record which operation was in flight when the supervisor killed
/// the backend — there is no in-flight register anywhere in `tunnel-cua` — so
/// a restart cannot narrow the declaration to the operation that was actually
/// running. Folding the map is what keeps this honest as the map changes: an
/// operation added with a new residue kind widens this automatically, where a
/// hand-written constant would quietly not.
pub const RESTART_RESIDUE: DesktopResidue = restart_residue();

const fn restart_residue() -> DesktopResidue {
    let mut residue = DesktopResidue::NONE;
    let mut index = 0;
    while index < Operation::INPUT.len() {
        residue = residue.union(interruption_residue(Operation::INPUT[index]));
        index += 1;
    }
    residue
}
