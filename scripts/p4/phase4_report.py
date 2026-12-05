"""Russian report generated from checked source artifacts."""
def render(d):
    a=d["native-arm"]; r=d["resource-budget"]; disk=d["deployment-manifest"]; orig=d["origins"]
    tests=d["tests"]; mib=1048576
    lines=["# СКАТ · PHASE 4. Сквозная проверка голосового агента",
        "",f"Отчёт для feature commit `{orig['report_commit']}`. Исходная PHASE 3.4 — `{orig['baseline'][1]}`. "
        "В отдельной ветке добавлены Go Agent, транспорт до штатного цикла распознавания, локальные протокольные стенды и проверка доказательств.",
        "", "## Вывод",
        "", "Один процесс Go и постоянный процесс Continuous Sherpa действительно обрабатывают непрерывный PCM без VPS. "
        "На x86-64 и нативном ARM64 локальный детектор инициировал сеанс, клиент передал PCM в двусторонний gRPC, обработал SSE и вернул корректный WAV из REST TTS. "
        "Все ответы облака в эксперименте заданы локальными стендами. Проверка акустики, качества реальных провайдеров и прямого естественного обращения остаётся открытой.",
        "", "## Реализация и границы",
        "", "`PCM → кольцо → Sherpa (1 поток) → событие + позиции → SpeechKit ASR v3 → DeepSeek Flash SSE → SpeechKit TTS v3 → WAV / timed drain → 400 мс guard → rearm`",
        "", "Основные исходники: agent/audio.go (PCM и кольцо), engine.go (единственный владелец потока и таймлайн), providers.go (клиенты), mock.go (локальные принимающие стороны), main.go (режим и одноразовое разрешение). scripts/p4/adapter.py проверяет SHA исходника детектора до применения адаптации. "
        "Использованы Sherpa-ONNX 1.13.8, ORT 1.28.2, streaming Zipformer small ru Vosk int8 от 16.08.2025, greedy search на CPU, mel 80 и один inference thread. Для runner использован Arm GNU 10.3-2021.07 с -march=armv8-a -O2 -ffp-contract=off, для агента Go 1.27.4 с CGO_ENABLED=0. Опция stable-initial для обычного режима предварительна. Stable-anywhere разрешена только в mock для воспроизводимого лексического контроля. "
        "Вход — WAV или raw PCM16LE mono 16 кГц через stdin. Внешний аудиодрайвер и адрес микрофона на MRC01 не определены. WAV содержит ответ TTS-стенда, 1600 отсчётов цифровой тишины. Акустическое воспроизведение и эхоподавление предстоит проверить отдельно.",
        "", "Транспорт использует 320 отсчётов на кадр; кандидат и подтверждение передаются в системе координат источника. Для ASR передаётся до секунды перед кандидатом, переменное кольцо 2–5 с. Тесты 2/4/5 проверяют совпадение байтов, границы и вытеснение. "
        "На испытательной фразе при политике anywhere начало передачи 28800, кандидат 44800, подтверждение 46400, конец 69120. Переданы 40320 отсчётов. SHA источника совпал с вычисленным получателем; для каждого хода сверялся соответствующий интервал источника. Это доказательство передачи отсчётов. Разметка физического начала естественной команды отсутствует.",
        "", "Сеанс прекращает захват по секунде тихого PCM либо 20-секундному пределу вместе с префиксом. Отдельное пятисекундное ожидание запоздалой команды после wake не реализовано. При отказе после READY процесс завершается контролируемо; повторный запуск детектора допускается при ошибке handshake. "
        "Ответ TTS ограничен и буферизован перед WAV; имитация проигрывания ждёт его длительность. Фактический отклик динамика и системное время первого физического звука неизвестны.",
        "", "## Источники и протоколы",""]
    for name,sha,paths,decision,reason in d["reuse-assessment"]:
        lines.append(f"- **{name}** · {decision}. {reason} Ревизия: {sha}. Файлы: {paths}.")
    lines+=["","ASR: Recognizer/RecognizeStreaming, mono LINEAR16_PCM, general, ru-RU; options первым сообщением, ограниченные чанки, half-close, обработка final и refinement. "
        "DeepSeek: deepseek-flash, SSE, thinking disabled, max_tokens 256. TTS: KZ v3 utteranceSynthesis, LINEAR16_PCM, 16 кГц. Точные хосты, методы и ссылки на первичную документацию в api-contracts.json. "
        "В live разрешены только фиксированные адреса, проверка TLS и времени, отдельный WAV с подтверждённым SHA, разовый grant и явные лимиты. Условия биллинга аккаунта и голос alena в регионе не проверены.",
        "", "## Матрица испытаний","",
        "| Среда | Опыт | Результат |","|---|---|---|",
        "| x86-64 Linux | Упоминание initial / упоминание anywhere / архивный обрезанный клип initial | 0 / 1 / 1 сеансов |",
        "| ARM64 Linux | Те же входы и режимы | 0 / 1 / 1 сеансов |",
        "| Нативный ARM64 | 60 повторов 10-секундного цикла с лексическим обращением | 60 полных сеансов; 9 600 000 отсчётов; 60 ответов WAV |",
        "| Capsule-14 и Capsule-15 44.90 | Каждый из трёх динамических ELF; статический Go; QEMU cortex-a35 | Обе цепочки зависимостей и оба функциональных запуска прошли. В госте проверены PCM self-test и событие Sherpa |",
        f"| Linux, протоколы и отказы | Go -race, включая отдельный длинный тест | {len(tests['go']['tests'])} результатов pass; 22 последовательных сеанса в одном процессе, 5 внесённых сетевых сбоев, 17 ответов и возврат в ожидание |",
        "| Регрессии | Архивные входы с проверенными хешами | 153 исторических проверки; 11 методов PHASE 3.3 в 46 исполнениях; 13 тестов PHASE 3.4 и 9 тестов доказательств |",
        f"| Linux только с loopback | Позитивные и отрицательные проверки без внешнего маршрута | {len(tests['offline']['tests'])} результатов pass, включая 3 подтеста. Оба TTS формата, сигнал до подтверждения при кольце 2/4/5 с, переполнение, недоступность child, неверный offset, ошибка WAV-выхода и guard |",
        "", "Проверены некорректный SSE, ошибка протокола ASR, дробление ответа, пустой финал, нормализация начального «Алиса», отказ при чужом TLS-сертификате, отмена, остановка downstream при отказе, лимит бюджета, SHA разрешённого WAV и отказ повторного grant после перезапуска. "
        "22 изолированных попытки с шестью отказами дополняют 22 последовательных обращения с пятью отказами. Сценарии внесения транспортных ошибок используют тестовую подачу события; отдельный soak использует настоящий детектор.",
        "", "## Таймлайн, CPU и память",
        "", "Миллисекунды с получения wake, одни и те же 60 ходов с mock-провайдерами. Поля partial отсутствуют у стенда, который отправляет только final; отдельный контрактный тест покрывает промежуточные сообщения. Позиция окончания произнесённого слова не размечена.",
        "", "| Событие | min | p50 | p95 | max |","|---|---:|---:|---:|---:|"]
    for key,row in a["stage_milliseconds_since_wake"].items():
        lines.append(f"| {key} | {row['minimum']} | {row['p50']} | {row['p95']} | {row['maximum']} |")
    iv=a["stage_intervals_ms"]["end_of_captured_audio_to_sink_start"]
    lines+=["",f"От конца переданного интервала PCM на часах источника до начала timed sink: p50 {iv['p50']} мс, p95 {iv['p95']} мс. Сюда входит передача префикса ASR с ограниченной скоростью. Сетевой RTT реальных сервисов неизвестен."]
    lines+=["",f"ARM64 part {a['platform']['cpu_part']}, MIDR {a['platform']['midr']}, {a['platform']['distro']}. За {r['wall_seconds']:.2f} с измерено {r['measured_cpu_seconds']:.2f} процессорных секунд, около {r['one_core_percent']:.2f}% одного ядра. "
        f"Пик суммы PSS {r['group_peak_pss_mib']:.2f} МиБ, пик PSS агента {r['agent_peak_pss_mib']:.2f} МиБ, очередь до {r['queue_frames']} кадров. "
        "Опрос /proc примерно каждые 150 мс. Пики RSS отдельных процессов и FD приведены в resource-budget.json. CPU включает запуск и весь mock в процессе агента; очень короткие пики между отсчётами возможны. Остаток памяти после загрузки штатной прошивки неизвестен.",
        "", "| Cgroup v2, МиБ | Пик заряда, МиБ | oom_kill | Сквозной сеанс |","|---:|---:|---:|---|"]
    for limit,row in sorted(r["pressure"].items(),key=lambda x:int(x[0])):
        m=row["metrics"]
        lines.append(f"| {limit} | {m['peak']/mib:.2f} | {m['memory_events']['oom_kill']} | {'завершён' if row['completed'] else 'прерван'} |")
    lines+=["", "Агент и потомки стартовали внутри нового cgroup с отключенным swap. Общий файловый кэш VM принудительно не очищался. Эти прогоны исследуют единый экземпляр; автоматическое восстановление аудиосеанса после OOM не доказано. "
        "Goroutine census, распределения CPU между отдельными mock-стадиями, рост после многочасовой работы и аппаратный cold-cache бюджет не измерены.",
        "", "## Размещение и решение",
        "",f"ARM64 Go ELF занимает {disk['files']['skat-agent'][1]:,} байт ({disk['files']['skat-agent'][1]/mib:.2f} МиБ), выше ориентира 10 МиБ. "
        f"Всего восемь исполняемых файлов, библиотек и файлов модели занимают {disk['total_bytes']:,} байт ({disk['total_bytes']/mib:.2f} МиБ). Две логические копии заняли бы {disk['two_copies_bytes']/mib:.2f} МиБ до накладных расходов. "
        "SHA обоих ARM ELF совпали у нативной и кросс-сборки. Учтены статический Go, framed runner, ORT и Sherpa C API, encoder/decoder/joiner и tokens. Оценка allocation в manifest предполагает блок 4 КиБ. "
        "Нужны права чтения для данных, исполнения для обоих ELF, CA и корректные часы, лицензии и уведомления; объёмы их размещения, места для временного обновления и свободного раздела на колонке не измерены. "
        "На госте проверена функциональная совместимость статического ELF, без интерпретатора и DT_NEEDED; полного перечня syscall в штатной песочнице и совместимости аппаратного ввода/вывода нет.",
        "", "Общий минимум Linux для Go 1.24+ — ядро 3.2, с futex и epoll для минимальных конфигураций. В таблице Go минимум именно для arm64 указан как TBD; стандартный GOARM64 — v8.0. В опыте QEMU user-mode системные вызовы обслуживало ядро CI-хоста. [Требования Go](https://go.dev/wiki/MinimumRequirements) · [Таблица Linux-портов](https://go.dev/wiki/Linux).",
        "", "Инструкция владельца: agent/LIVE-SETUP-RU.md. Сначала бесплатный mock и проверка настроек. Для живого теста нужны права на конкретную запись, разрешение на передачу и расходы, ключи владельца, регион KZ и проверенный бюджет. Запросы к реальным SpeechKit/DeepSeek не выполнялись. "
        "Следующая программная проверка — разрешённые естественные обращения и парные упоминания с заранее размеченным началом команды на обычном Linux. Для решения по MRC01 нужны отдельные безопасные измерения доступной памяти и файловой системы. Действуют MRC01-READONLY-AND-BACKUP-PLAN.md, требование двух проверенных копий полного бэкапа и подтверждение способа восстановления точной ревизии.",
        "", "## Происхождение",""]
    for role,pin in sorted(orig["jobs"].items()):
        run,sha,ident,name,digest=pin
        lines.append(f"- {role}: [CI {run}](https://github.com/{orig['repository']}/actions/runs/{run}), {name} #{ident}, commit `{sha}`, SHA-256 `{digest}`.")
    x=tests["offline"]
    lines.append(f"- Изолированные от внешней сети тесты: [job {x['job']}](https://github.com/{orig['repository']}/actions/runs/{x['run']}/job/{x['job']}), commit `{x['commit']}`. Использованы только имена успешных тестов.")
    lines+=["","Атрибуция лексического материала: Tatoeba, CC BY 4.0, fjay69 и EugeneGS. Изменения для короткого опыта: вырезка или дополнение цифровой тишиной и повторы. Предыдущий результат 40/42 вырезок относится к лексике. Новых дикторов и независимых акустических условий эти повторы не добавили."]
    lines+=["", "Первые два запуска с реальным дочерним процессом выявили несовместимость handshake профиля initial/anywhere. "
        "Исправлен генератор отдельного адаптера, после чего новые host, ARM и ABI задания прошли. Исторический набор из первого задания со статусом success использован отдельно. Первоначальная проверка сетевой изоляции читала список интерфейсов из sysfs и прервалась до запуска тестов; повторная проверяет интерфейсы через netlink в новом namespace. "
        "Финальный ZIP содержит только десять документов и SHA256SUMS. Архив сверяется в отдельном CI задании по внешнему digest и повторной сборке отчёта из источников. Статус проверки относится к ZIP после успешного verify.",
        "", "## Итоговые статусы","", "```text",
        "PHASE 4: PARTIAL","PREPARATION / MOCK SCOPE: COMPLETE (файловый и timed sink)",
        "BASELINE VERIFICATION: PASS","VOICE AGENT IMPLEMENTATION: PASS","REAL SHERPA WAKE INTEGRATION: PASS",
        "WAKE ADDRESS POLICY: PROVISIONAL","DIRECT HUMAN ADDRESS VALIDATION: NOT TESTED","AUDIO HANDOFF TRANSPORT: PASS","NATURAL COMMAND HANDOFF: NOT TESTED",
        "ASR V3 CONTRACT: PASS","ASR V3 LIVE: NOT TESTED","DEEPSEEK CONTRACT: PASS","DEEPSEEK LIVE: NOT TESTED","TTS V3 CONTRACT: PASS","TTS V3 LIVE: NOT TESTED",
        "HOST REAL-WAKE + MOCK CLOUD E2E: PASS","NATIVE ARM64 REAL-WAKE + MOCK CLOUD E2E: PASS","LIVE PROVIDER E2E: NOT TESTED","NATURAL HUMAN LIVE E2E: NOT TESTED",
        "OFFLINE IDLE / NO AUDIO UPLOAD: PASS (mock)","CANCELLATION / REARM / FAILURE RECOVERY: PASS (испытанные транспортные ошибки)",
        "CAPSULE-14 ABI: PASS","CAPSULE-14 QEMU FUNCTIONAL: PASS","CAPSULE-15 ABI: PASS","CAPSULE-15 QEMU FUNCTIONAL: PASS",
        "INTEGRATED RESOURCE BUDGET: PARTIAL","NATIVE CORTEX-A35 REAL-TIME: NOT TESTED","MRC01 EXACT HARDWARE: NOT TESTED",
        "FULL ORIGINAL BACKUP: NOT PERFORMED","RECOVERY VALIDATION: NOT PERFORMED","MRC01 PRODUCTION READINESS: NOT VALIDATED",
        "LOCAL LIVE SETUP / SECRET HANDLING: PASS (офлайн)","LIVE AUTHORIZATION: NOT GRANTED","LIVE BUDGET GATE MOCK TEST: PASS","ACTUAL LIVE SPEND: NOT TESTED",
        "ARTIFACT VERIFICATION: PASS только при успешном отдельном verify_artifact","PRODUCTION BASELINE CHANGED: NO","MAIN CHANGED: NO","PHYSICAL DEVICE CHANGED: NO","```",""]
    return "\n".join(lines)
