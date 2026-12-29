import type { AwgEngineInfo } from "@/types/api";

/** Строка статуса для выбранного движка AWG (4.2.1): движок и причина выбора. */
export function engineStatusLine(e: Pick<AwgEngineInfo, "engine" | "reason">): string {
  if (!e.engine) return "";
  return e.reason ? `${e.engine}: ${e.reason}` : e.engine;
}
