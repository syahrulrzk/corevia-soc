import { useSyncExternalStore } from "react";

const subscribe = () => () => {};

/** false saat render server dan hydration, true setelahnya. */
export function useMounted() {
  return useSyncExternalStore(subscribe, () => true, () => false);
}
