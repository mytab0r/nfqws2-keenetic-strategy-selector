import type { AwgRoutingState } from "@/types/api";

export interface RoutingStateView {
  kind: "applying" | "error" | "not-ready" | "stale-revision" | "warning" | "reconnect";
  role: "status" | "alert";
  text: string;
}

/**
 * Выбор сообщения карточки «Состояние маршрутизации».
 * Бэкенд применяет сохранённую маршрутизацию автоматически, поэтому в UI
 * нет действий «применить/закоммитить» вручную — только информирующее состояние:
 * применяется / ошибка / не готово / ревизия не подтверждена / предупреждение /
 * уведомление о переподключении.
 * Приоритет веток: applying > error > warning при !ready > не подтверждена ревизия
 * > !ready > warning > reconnect.
 */
export function routingStateMessage(state: AwgRoutingState | undefined, reconnectRevision: number): RoutingStateView | null {
  if (state?.applying) return { kind: "applying", role: "status", text: "Настройки применяются: подготавливаем DNS и маршруты." };
  if (state?.error) return { kind: "error", role: "alert", text: `Не удалось подготовить маршруты: ${state.error}` };
  if (state?.warning && state.revision > 0 && !state.ready)
    return { kind: "not-ready", role: "status", text: state.warning };
  if (state && state.revision > 0 && !state.ready && state.revision > (state.applied_revision ?? 0))
    return { kind: "stale-revision", role: "status", text: `Сохранённая ревизия маршрутов ${state.revision} ещё не подтверждена роутером (действует ${state.applied_revision ?? "—"}); бэкенд применяет её автоматически.` };
  if (state && state.revision > 0 && !state.ready)
    return { kind: "not-ready", role: "status", text: `Сохранённые маршруты (ревизия ${state.revision}) ещё не подтверждены роутером.` };
  if (state?.warning) return { kind: "warning", role: "status", text: state.warning };
  if (reconnectRevision > 0)
    return { kind: "reconnect", role: "status", text: "Маршруты применены. Открытые соединения нужно переподключить: перезагрузите уже открытый сайт или повторно подключите приложение." };
  return null;
}
