import { blockedMessage } from '../tools.js';

export function checkFactory(factory, name) {
  if (typeof factory !== 'function') throw new TypeError('Pass the ' + name + ' function from your framework package.');
}

// A blocked call becomes a message the model can read; any other error propagates, because the
// tool may have run (a tool failure, or an outcome that still has to be delivered).
export async function runGoverned(governed, name, input, options, onBlocked) {
  try {
    return await governed.execute(name, input, options);
  } catch (error) {
    if (error?.name !== 'CanaryBlockedError' || onBlocked === 'throw') throw error;
    return typeof onBlocked === 'function' ? onBlocked(error) : blockedMessage(error);
  }
}

export const asText = value => typeof value === 'string' ? value : JSON.stringify(value ?? null);
