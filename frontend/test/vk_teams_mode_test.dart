// SPDX-FileCopyrightText: 2026 luminescq
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
import 'package:flutter_test/flutter_test.dart';
import 'package:frontend/l10n/app_locale.dart';
import 'package:frontend/l10n/core_line_localizer.dart';
import 'package:frontend/service/logs.dart';

void main() {
  setUp(() {
    LogService.developerMode = false;
    LogService().clear();
  });

  tearDown(() {
    LogService.developerMode = false;
    LogService().clear();
  });

  test('VK Teams mode label and hint are available', () {
    expect(S.optVkTeams, 'VK Teams');
    expect(S.warnVkTeamsInfo, isNotEmpty);
  });

  test('VK Teams core log lines are kept in normal mode and localized', () {
    final samples = [
      '[VK Teams] Кэш кредов не сохранён: disk full',
      '[VK Teams] На сохранённых кредах в прошлый раз не поднялся ни один поток — беру новые',
      '[STREAM 100] [VK Teams] Креды получены из кэша: TURN turn:192.0.2.1:19302',
      '[STREAM 100] [VK Teams] Регистрирую гостя и создаю звонок (попытка 1/3)...',
      '[STREAM 100] [VK Teams] Креды получены: TURN turn:192.0.2.1:19302, живут ещё 470 мин',
      '[STREAM 100] [VK Teams] Ошибка: rate limit',
    ];
    for (final line in samples) {
      expect(CoreLineLocalizer.covers(line), isTrue, reason: line);
      LogService().add(line);
    }
    expect(LogService().lines.length, samples.length);
  });
}
