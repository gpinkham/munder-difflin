/**
 * Whether the app types `/remote-control <name>` into the orchestrator's
 * terminal when it starts (useHive.ts). On by default, as it always was.
 *
 * Two things turn it off:
 * - the person, with the Settings switch `orchestratorRemoteControlAtStart: false`;
 * - Claude Code's own `disableRemoteControl: true` in a managed or user settings
 *   file, where the command cannot succeed and only leaves a stuck prompt.
 *
 * An organisation switch that lives only on the server shows in no local file,
 * which is why the Settings switch exists at all.
 */

export type RemoteControlSkipReason = 'setting-off' | 'disabled-in-claude-settings';

/** True when one settings file's text sets `disableRemoteControl` to true. A
 *  file JSON.parse cannot read is searched as text, so a stray comma does not
 *  bring the stuck prompt back. */
export function settingsDisableRemoteControl(text: string): boolean {
  try {
    const parsed: unknown = JSON.parse(text);
    if (parsed && typeof parsed === 'object') {
      return (parsed as Record<string, unknown>).disableRemoteControl === true;
    }
    return false;
  } catch {
    return /"disableRemoteControl"\s*:\s*true\b/.test(text);
  }
}

/** Why the start-up `/remote-control` is not sent, or null to send it. */
export function remoteControlAtStartSkipReason(input: {
  setting: boolean | undefined;
  settingsTexts: readonly string[];
}): RemoteControlSkipReason | null {
  if (input.setting === false) return 'setting-off';
  if (input.settingsTexts.some(settingsDisableRemoteControl)) return 'disabled-in-claude-settings';
  return null;
}
