import type { AwgRoutingState } from "@/types/api";

export interface RoutingStateView {
  kind: "applying" | "error" | "not-ready" | "stale-revision" | "warning" | "reconnect";
  role: "status" | "alert";
  text: string;
  /** Показать кнопку «Применить маршруты» (apply+commit). */
  showApply: boolean;
}

/**
 * Выбор сообщения карточки «Состояние маршрутизации».
 * Приоритет веток: applying > error > warning при !ready > неприменённая ревизия > !ready > warning > reconnect.
 * Warning при !ready никогда не остаётся без действия: показывается сам warning + кнопка применения.
 */
export function routingStateMessage(state: AwgRoutingState | undefined, reconnectRevision: number): RoutingStateView | null {
  if (state?.applying) return { kind: "applying", role: "status", text: "Настройки применяются: подготавливаем DNS и маршруты.", showApply: false };
  if (state?.error) return { kind: "error", role: "alert", text: `Не удалось подготовить маршруты: ${state.error}`, showApply: false };
  if (state?.warning && state.revision > 0 && !state.ready)
    return { kind: "not-ready", role: "status", text: state.warning, showApply: true };
  if (state && state.revision > 0 && !state.ready && state.revision > (state.applied_revision ?? 0))
    return { kind: "stale-revision", role: "status", text: `Сохранённая ревизия маршрутов ${state.revision} не применена — на роутере действует ${state.applied_revision ?? "—"}.`, showApply: true };
  if (state && state.revision > 0 && !state.ready)
    return { kind: "not-ready", role: "status", text: `Сохранённые маршруты (ревизия ${state.revision}) пока не подтверждены роутером — примените их повторно.`, showApply: true };
  if (state?.warning) return { kind: "warning", role: "status", text: state.warning, showApply: false };
  if (reconnectRevision > 0)
    return { kind: "reconnect", role: "status", text: "Маршруты применены. Открытые соединения нужно переподключить: перезагрузите уже открытый сайт или повторно подключите приложение.", showApply: false };
  return null;
}