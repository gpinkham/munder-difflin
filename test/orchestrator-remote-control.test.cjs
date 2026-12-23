'use strict';

// The /remote-control the app types into the orchestrator at start: a Settings
// switch (default on) and Claude's own disableRemoteControl can stop it, and the
// other start-up prompts still go (shared/orchestratorRemoteControl.ts).

const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const loadTs = require('./load-ts.cjs');

const { remoteControlAtStartSkipReason, settingsDisableRemoteControl } = loadTs('src/shared/orchestratorRemoteControl.ts');
const read = (p) => fs.readFileSync(path.join(__dirname, '..', p), 'utf8');

test('ON: with nothing saved, or the switch on, the command is sent (today\'s behaviour)', () => {
  assert.equal(remoteControlAtStartSkipReason({ setting: undefined, settingsTexts: [] }), null);
  assert.equal(remoteControlAtStartSkipReason({ setting: true, settingsTexts: [] }), null);
  assert.equal(remoteControlAtStartSkipReason({ setting: true, settingsTexts: ['{"model":"opus"}', '{"disableRemoteControl":false}'] }), null);
});

test('OFF: the Settings switch off skips it', () => {
  assert.equal(remoteControlAtStartSkipReason({ setting: false, settingsTexts: [] }), 'setting-off');
});

test('Claude settings with disableRemoteControl: true skip it even with the switch on', () => {
  assert.equal(
    remoteControlAtStartSkipReason({ setting: true, settingsTexts: ['{}', '{"disableRemoteControl": true}'] }),
    'disabled-in-claude-settings'
  );
  assert.equal(remoteControlAtStartSkipReason({ setting: undefined, settingsTexts: ['{"disableRemoteControl":true}'] }), 'disabled-in-claude-settings');
});

test('disableRemoteControl is read strictly: only boolean true counts, a broken file is searched as text', () => {
  assert.equal(settingsDisableRemoteControl('{"disableRemoteControl": true}'), true);
  assert.equal(settingsDisableRemoteControl('{"disableRemoteControl": "true"}'), false);
  assert.equal(settingsDisableRemoteControl('{"disableRemoteControl": false}'), false);
  assert.equal(settingsDisableRemoteControl('{"env": {"disableRemoteControl": true}}'), false);
  assert.equal(settingsDisableRemoteControl('[]'), false);
  assert.equal(settingsDisableRemoteControl('{ "disableRemoteControl": true, }'), true);
  assert.equal(settingsDisableRemoteControl('{ "disableRemoteControl": false, }'), false);
  assert.equal(settingsDisableRemoteControl(''), false);
});

test('useHive asks main first and types /remote-control only when allowed; the boot prompts are outside that gate', () => {
  const src = read('src/renderer/src/hooks/useHive.ts');
  const ask = src.indexOf('window.cth.orchestratorRemoteControlAtStart()');
  const gate = src.indexOf('if (remoteCommand && remoteAllowed) {');
  const send = src.indexOf("source: 'remote-control'", gate);
  const boot = src.indexOf('await submitToPty(GOD_PTY, INITIAL_GOD_PROMPT', gate);
  assert.ok(ask > 0, 'useHive no longer asks main');
  assert.ok(gate > ask, 'the send is not gated on the answer');
  assert.ok(send > gate, 'the /remote-control send moved out of the gate');
  // The gate's block closes before the orientation prompt, so OFF still sends it.
  const block = src.slice(gate, boot);
  assert.ok(boot > send && /\n\s*\}\n\s*if \(!cancelled && !resumedGod\)/.test(block), 'the orientation prompt is inside the remote-control gate');
  // A failed ask keeps today's behaviour.
  assert.match(src, /orchestratorRemoteControlAtStart\(\)\.then\(\(r\) => r\.send !== false, \(\) => true\)/);
});

test('main decides from the saved switch and the user and managed Claude settings only', () => {
  const src = read('src/main/index.ts');
  const i = src.indexOf("ipcMain.handle('orchestrator:remote-control-at-start'");
  assert.ok(i > 0, 'no handler');
  const body = src.slice(i, i + 1200);
  assert.match(body, /readConfig\(\)\.orchestratorRemoteControlAtStart/);
  assert.match(body, /scope !== 'user' && scope !== 'managed'/);
  assert.match(body, /remoteControlAtStartSkipReason\(/);
  assert.match(body, /kind: 'remote-control-skipped'/);
  assert.match(read('src/preload/index.ts'), /ipcRenderer\.invoke\('orchestrator:remote-control-at-start'\)/);
});

test('Settings: the switch reads absent as on and stages its change', () => {
  const modal = read('src/renderer/src/components/SettingsModal.tsx');
  assert.match(modal, /cfgX\.orchestratorRemoteControlAtStart !== false/);
  assert.match(modal, /stage\(\{ orchestratorRemoteControlAtStart: next \}/);
  const en = JSON.parse(read('src/renderer/src/i18n/locales/en.json')).settings.autonomy;
  for (const k of ['remoteAtStart', 'remoteAtStartOn', 'remoteAtStartOff']) assert.ok(en[k], `${k} missing from en.json`);
});

test('orchestrator prompt text does not promise phone approval as a given', () => {
  const hive = read('src/main/hive.ts');
  assert.doesNotMatch(hive, /the human can approve from their phone with \/remote-control/);
  assert.match(hive, /or from their phone, when Remote Control is connected/);
  const hook = read('src/renderer/src/hooks/useHive.ts');
  assert.doesNotMatch(hook, /\(the human can approve them remotely from their phone\)/);
  assert.match(hook, /when Remote Control is connected, the human can also approve them from their phone/);
});
