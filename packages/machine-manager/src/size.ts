/**
 * How large a machine is, in whatever way its provider lets one say so.
 *
 * Some providers take any number of processors and any memory, some have a list
 * of sizes, and some hold the memory to a ratio of the processors.  So each
 * driver gives a list of inputs, and an app shows them without knowing any of
 * those rules: a choice from a list, or a number.  After each change the app
 * asks again, and gets the inputs with the limits that hold then.
 */

/** What a machine comes to, for people and for prices. */
export interface Size {
  cpus: number;
  memoryGb: number;
  /** `null`: as much as the provider gives. */
  diskGb: number | null;
  arch: 'x64' | 'arm64';
}

/** By the input's `id`.  `null` leaves it to the provider, like one that is not there. */
export type SizeValues = Record<string, string | number | null>;

interface About {
  /**
   * Apps have their own words for `size`, `cpus`, `memoryGb`, `diskGb` and
   * `arch`, in each of their languages, and show `label` for any other.
   */
  id: string;
  label: string;
}

export interface ChoiceInput extends About {
  kind: 'choice';
  options: { value: string; label: string }[];
  value: string;
}

export interface NumberInput extends About {
  kind: 'number';
  min: number;
  max: number;
  /** From `min`. */
  step: number;
  unit?: 'GB';
  /** Whether it may be `null`. */
  optional: boolean;
  value: number | null;
}

export type SizeInput = ChoiceInput | NumberInput;

export interface Sizing {
  /** In the order to show them.  The limits of each depend only on those before it. */
  inputs: SizeInput[];
  /** Inputs that got another value than was asked for, because the provider does not have it. */
  changed: string[];
  size: Size;
  usdPerHour: number;
}

export const sizeValues = (inputs: readonly SizeInput[]): SizeValues => (
  Object.fromEntries(inputs.map(({ id, value }) => [id, value]))
);

/**
 * Asks for one input after another, so a driver reads like the provider's own
 * rules:
 *
 *     const form = new SizeForm(values);
 *     const cpus = form.number('cpus', { min: 1, max: 8, usual: 2 });
 *     const memoryGb = form.number('memoryGb', { min: cpus * 2, max: cpus * 8, step: 2, unit: 'GB', usual: cpus * 4 });
 *     return form.done({ cpus, memoryGb, diskGb: null, arch: 'x64' }, cpus * 0.05);
 *
 * What does not fit becomes the nearest that does, and is told in `changed`.
 */
export class SizeForm {
  readonly #asked: SizeValues;
  readonly #inputs: SizeInput[] = [];
  readonly #changed: string[] = [];

  constructor(asked: SizeValues) {
    this.#asked = asked;
  }

  choice(id: string, { label = LABELS[id] ?? id, options, usual }: {
    label?: string; options: { value: string; label: string }[]; usual?: string;
  }): string {
    const fallback = options.find(({ value }) => value === usual) ?? options[0];
    if (fallback === undefined) {
      throw new Error(`there is nothing to choose for ${id}`);
    }
    const asked = this.#ask(id);
    const isThere = options.some(({ value }) => value === asked);
    const value = isThere ? String(asked) : fallback.value;
    this.#add({ id, label, kind: 'choice', options, value }, asked);
    return value;
  }

  number(id: string, limits: NumberLimits & { optional: true }): number | null;
  number(id: string, limits: NumberLimits & { usual: number }): number;
  number(id: string, {
    label = LABELS[id] ?? id, min, max: most, step = 1, unit, usual = null, optional = false,
  }: NumberLimits & { usual?: number | null; optional?: boolean }): number | null {
    // As people write it: 0.1 and two steps of 0.1 are 0.3, and not 0.30000000000000004.
    const at = (steps: number): number => Number((min + steps * step).toFixed(9));
    // The last one that the steps reach.
    const max = at(Math.max(0, Math.floor((most - min) / step + 1e-9)));
    const fit = (wanted: number): number => (
      Math.min(max, Math.max(min, at(Math.round((wanted - min) / step))))
    );
    const asked = this.#ask(id);
    const isNumber = typeof asked === 'number' && Number.isFinite(asked);
    const wanted = isNumber ? asked : usual;
    const value = wanted === null ? (optional ? null : min) : fit(wanted);
    this.#add({ id, label, kind: 'number', min, max, step, ...(unit === undefined ? {} : { unit }), optional, value }, asked);
    return value;
  }

  done(size: Size, usdPerHour: number): Sizing {
    const known = new Set(this.#inputs.map(({ id }) => id));
    return {
      inputs: this.#inputs,
      changed: [...this.#changed, ...Object.keys(this.#asked).filter((id) => !known.has(id) && this.#ask(id) !== undefined)],
      size,
      usdPerHour,
    };
  }

  #ask(id: string): string | number | undefined {
    return (Object.hasOwn(this.#asked, id) ? this.#asked[id] : undefined) ?? undefined;
  }

  #add(input: SizeInput, asked: string | number | undefined): void {
    this.#inputs.push(input);
    if (asked !== undefined && asked !== input.value) {
      this.#changed.push(input.id);
    }
  }
}

interface NumberLimits {
  label?: string;
  min: number;
  max: number;
  step?: number;
  unit?: 'GB';
}

const LABELS: Readonly<Record<string, string>> = {
  size: 'Size', cpus: 'CPU', memoryGb: 'Memory', diskGb: 'Disk', arch: 'Processor',
};
