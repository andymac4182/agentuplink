/** What an app is told, by a code it can put into words. */

export type MachinesErrorCode =
  | 'invalid' | 'not_found' | 'forbidden' | 'not_set_up' | 'repository_not_allowed'
  | 'limit_reached' | 'budget_reached' | 'busy' | 'unsaved_work' | 'changed' | 'unsupported'
  | 'provider_refused' | 'provider_unavailable' | 'machines_exist' | 'unavailable'
  | 'github_refused' | 'github_unavailable' | 'ai_refused' | 'ai_unavailable'
  | 'settings_outdated' | 'size_gone';

const STATUS: Record<MachinesErrorCode, number> = {
  invalid: 400,
  not_found: 404,
  forbidden: 403,
  not_set_up: 409,
  settings_outdated: 409,
  size_gone: 409,
  repository_not_allowed: 403,
  limit_reached: 409,
  budget_reached: 409,
  busy: 409,
  unsaved_work: 409,
  changed: 409,
  unsupported: 409,
  provider_refused: 409,
  provider_unavailable: 503,
  machines_exist: 409,
  unavailable: 503,
  github_refused: 409,
  github_unavailable: 503,
  ai_refused: 409,
  ai_unavailable: 503,
};

export class MachinesError extends Error {
  readonly code: MachinesErrorCode;
  readonly details: Record<string, unknown>;

  constructor(code: MachinesErrorCode, message: string, details: Record<string, unknown> = {}) {
    super(message);
    this.name = 'MachinesError';
    this.code = code;
    this.details = details;
  }

  get status(): number {
    return STATUS[this.code];
  }
}
