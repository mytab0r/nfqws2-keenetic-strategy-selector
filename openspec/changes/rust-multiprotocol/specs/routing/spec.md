# Delta spec: routing (proxy target)

## ADDED Requirements

### Requirement: цель `proxy` в модели маршрутизации
Зона может иметь `route: "proxy"` без `tunnel_id`. `awg-rules` валидирует
значение, не относит его к `tunnel` в `direction()`, строит синтетическую
цель `Target::Proxy` независимо от AWG-строк.

#### Scenario: зона route proxy
- **WHEN** зона имеет `route: "proxy"` и домены/адреса
- **THEN** план содержит цель `proxy`, а применение создаёт nft-таблицу
  `inet n2s_proxy` (prerouting + output, TCP), `ip rule` pref 70 lookup 17841
  с уникальным mark и `ip route add local default dev lo table 17841`
  (v4/v6); UDP в цель не попадает

#### Scenario: apply/rollback/verify
- **WHEN** применяется план с целью `proxy`
- **THEN** kernel устанавливает таблицу/правила/маршрут, проверяет их
  наличие, а rollback/disabled снимает их; тест fake-router фиксирует
  команды, тест конфликтов марок проходит

#### Scenario: недопустимый route
- **WHEN** `route` не из `""|tunnel|direct|proxy`
- **THEN** валидация отклоняет модель

### Requirement: автоматическое применение и лечение
Сохранённая маршрутизация с `route: "proxy"` применяется автоматически
(старт/изменение/фоновый цикл), доктор проверяет nft/ip rule/local route и
лечит расхождения без ручной кнопки.
