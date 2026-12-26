// Loaded into the T3 Code under test before its own code: keeps this copy apart from an installed
// T3 Code, whose folder, keychain item and links it would otherwise share.
"use strict";
const os = require("node:os");
const { app, safeStorage } = require("electron");

const home = process.env.TRY_HOME;
if (!home) throw new Error("TRY_HOME is not set");
os.homedir = () => home;
require("node:module").syncBuiltinESMExports();

// macOS names the keychain item after the app: "<name> Safe Storage".
const setName = app.setName.bind(app);
setName(process.env.TRY_NAME);
app.setName = () => {};
// Electron itself then sets app.name to the productName in package.json, without calling setName.
// app.name can't be redefined, but Electron calls setDesktopName right after it and before the app's code.
const setDesktopName = app.setDesktopName.bind(app);
app.setDesktopName = (name) => {
  setDesktopName(name);
  setName(process.env.TRY_NAME);
};
// Links to t3code: must go on opening the installed app.
app.setAsDefaultProtocolClient = () => false;

if (process.platform === "linux") {
  app.commandLine.appendSwitch("password-store", "basic");
  safeStorage.setUsePlainTextEncryption(true);
}
