/** Each effect owner returns a timer handle only to the clock that created it. */
export type TimerHandle = number | ReturnType<typeof globalThis.setTimeout>;
export interface TimerClock {
  setTimeout(callback: () => void, delay: number): TimerHandle;
  clearTimeout(timer: TimerHandle): void;
}
