type Preference = "language" | "theme";

export function readPreference<T extends string>(
  name: Preference,
  choices: readonly T[],
): T | undefined {
  try {
    const value = window.localStorage.getItem(`patchlens.${name}`);
    return choices.find((choice) => choice === value);
  } catch {
    return undefined;
  }
}

export function savePreference(name: Preference, value: string): void {
  try {
    window.localStorage.setItem(`patchlens.${name}`, value);
  } catch {
    // The session still works with browser storage disabled.
  }
}
