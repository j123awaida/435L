// Preloaded into Newman by run_postman.py --hide-logins. Its output is piped through Python, so Newman cannot
// see the console and would wrap at 60 columns; this reports the width of the window it is shown in.
const tty = require('tty');
tty.isatty = () => true;
process.stdout.isTTY = true;
process.stdout.columns = 155;
process.stdout.getWindowSize = () => [155, 50];
for (const name of ['clearLine', 'cursorTo', 'moveCursor']) process.stdout[name] = process.stdout[name] || (() => true);
