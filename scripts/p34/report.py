"""Render the Russian evidence report from validated, unit-labelled measurements."""
import statistics as st
import verification as v

BASE_URL="https://github.com/AlmaziGG/tflite-arm64-cloud-build"


def fmt(value,n=2):
    if value is None:return "н/д"
    if isinstance(value,(str,int)):return str(value)
    return f"{value:.{n}f}".replace(".",",")


def table(headers,rows):
    def line(values):return "| "+" | ".join(map(str,values))+" |"
    return "\n".join([line(headers),line(["---"]*len(headers)),*[line(row) for row in rows]])


def policy(row):
    return " · ".join("/".join(str(p[k]) for k in ("tp","fn","fp")) for p in row["policies"])


def source_link(run,ident):
    return f"[{ident}]({BASE_URL}/actions/runs/{run}/artifacts/{ident})"


def summarize(native,summary,deploy,address,reg,origins,status):
    rows=native["workloads"];p=native["platform"]
    yield "# СКАТ · PHASE 3.4 · Нативная проверка Continuous Sherpa"
    yield ("**Исследование частично завершено.** Рабочая конфигурация для проверки — офлайн Continuous Sherpa с одним потоком. "
           f"Функциональный результат на стандартной GitHub ARM64 VM — **{summary['functional']}**, "
           f"своевременная обработка потока PCM — **{summary['real_time']}**, часовой прогон — **{summary['soak']}**. "
           "Отдельный разрешённый Cortex-A35 и новые размеченные обращения отсутствовали по подтверждению владельца. "
           "Физическая MRC01, захват микрофона и акустическое воспроизведение не испытывались.")
    yield "## Стенд, исходный профиль и среда"
    yield table(["Показатель","Измерение"],[
        ["Тип",p["classification"]+" / VM "+str(p["virtualization"])],
        ["Фактическая метка, архитектура",p["label"]+" / "+p["arch"]],
        ["MIDR и CPU implementer/part",f"{p['midr']}, {p['implementer']} / {p['cpu_part']}"],
        ["Ядро, дистрибутив и libc",f"{p['kernel']}, {p['distro']}, {p['glibc']}"],
        ["ELF процесса и PID 1",f"{p['elf_self']} и {p['elf_pid1']} (EM_AARCH64)"],
        ["Возможности ISA VM"," ".join(p["features"])],["vCPU / affinity VM / quota",f"{p['cpus']} / {p['affinity']} / {p['quota']}"],
        ["MemTotal / MemAvailable при инвентаризации",f"{p['mem_total_kib']} / {p['mem_available_kib']}"],
        ["Свободно на ФС VM, байт",p["storage_free_bytes"]],
        ["Governor / частота / температура",f"{fmt(p['governor'])} / {fmt(p['frequency_khz'])} / {p['thermal_millidegrees'] or 'н/д'}"],
        ["Загруженная ORT / Sherpa",f"{native['version']} / 1.13.8"],
        ["Технический профиль","Zipformer-small-ru, int8 encoder/joiner, CPU, greedy_search, 1 поток, 80 признаков"],
        ["Вход","PCM16LE mono 16 kHz, 320 отсчётов, опрос через 5 блоков, endpoint 2,4/1,2/20 с и rollover 20 с"]])
    yield ("Linux определяет Arm implementer 0x41 / part 0xd49 как Neoverse N2 и 0xd04 как Cortex-A35. Это идентификация CPU, "
           "которую показывает виртуальная машина. Физический сервер и точная частота гостю неизвестны. Программа запускается прямо "
           "ядром ARM64. Только закреплённые x86 инструменты сборки, исторический декодер аудиофайлов и отдельно обозначенный "
           "функциональный smoke двух OTA использовали пользовательскую трансляцию. Стандартная GitHub VM публичного репозитория "
           "не расходует платные минуты larger runners. Репозиторий сообщил 0 зарегистрированных self-hosted runners. "
           "[Справочник GitHub](https://docs.github.com/en/actions/reference/runners/github-hosted-runners) · "
           "[CPU part в ядре Linux](https://github.com/torvalds/linux/blob/v6.12/arch/arm64/include/asm/cputype.h).")
    yield "## Сравнительная матрица"
    yield table(["Исполнение","Функция","Подача по часам","Час","Ограничение вывода"],[
        ["Linux x86-64, PHASE 3.3","40/42 стабильных","PASS","180/180","94,81 MiB peak RSS, 123,50 CPU-с за час"],
        ["QEMU Cortex-A35, Capsule-14 и 15, PHASE 3.3","40/42 стабильных на каждой","FAIL, 0,80 / 300 с","не проводился","первый тяжёлый Decode около 1,4 с"],
        ["Нативная ARM64 VM, PHASE 3.4",summary["functional"],summary["real_time"],summary["soak"],"текущие измерения ниже"],
        ["Нативный Cortex-A35","NOT TESTED","NOT TESTED","NOT TESTED","доступного разрешённого стенда нет"],
        ["Физическая MRC01","NOT TESTED","NOT TESTED","NOT TESTED","ревизия, память, звук, частоты неизвестны"]])
    yield "## Функциональные результаты, время и поток PCM"
    yield ("Один внешний producer задаёт абсолютные монотонные дедлайны. Внутренний pacing отключён. "
           "Чтение событий и диагностики выполняется независимо. Граница очереди 16 000 отсчётов включает "
           "уже наступившие по часам отсчёты, ещё не подтверждённые завершением блока. Это консервативная верхняя оценка. "
           "Измеряются фактическое заполнение канала ОС и короткие записи. «Завершено» учитывает последние неполные блоки. "
           "Для A количество fed обязано совпасть с входом при полном проходе. CPU и RTF в первой таблице взяты из самого процесса; "
           "RTF при подаче по часам включает ожидание. Ускоренный режим даёт вычислительный RTF. "
           "Столбцы решений в порядке: первое точное совпадение в любой позиции, два последовательных, начальный токен, стабильный начальный токен. "
           "Последняя политика реализована отдельным наблюдателем. У исходного бинарника baseline нет её телеметрии.")
    run_rows=[];time_rows=[];resource=[];lat=[];pressure=[]
    for k,r in rows.items():
        z=r["finish"];audio=r["planned"]/16000
        steady=z[3]/1000 if z else None
        cpu=z[4]/1000 if z else None
        run_rows.append([k,fmt(audio),fmt(r["written"]/16000),fmt(r["completed"]/16000),r["fed"] if r["fed"] is not None else "н/д",r["exit"],r["reason"],policy(r)])
        d=r["metrics"]["decode"];block=r["metrics"]["block"];q=r["metrics"]["queue"]
        time_rows.append([k,fmt(r["init"][0] if r["init"] else None),fmt(steady),fmt(r["wall_s"]),fmt(steady/audio if z else None,4),
            fmt((steady+r["init"][0]/1000)/audio if z else None,4),fmt(cpu),fmt(100*cpu/steady if z else None),d["n"],
            "/".join(fmt(d[n]) for n in ("p50","p95","p99","max")),fmt(block["p95"])])
        if r["paced"]:
            pressure.append([k,r["pipe_cap_bytes"],r["pipe_peak_bytes"],r["blocked"],r["queue_peak_samples"],
                "/".join(fmt(q[n]) for n in ("p95","p99","max")),fmt(r["metrics"]["arrival"]["p95"]),
                fmt(r["metrics"]["dequeue"]["p95"]),fmt(r["metrics"]["delivery"]["p95"]),
                fmt(r["last5s_queue_ms"]["p50"]),r["remaining"]])
            lat.append([k,*[" / ".join(fmt(p[domain]["p95"]) if p[domain] else "н/д" for domain in ("pcm_ms","consumer_ms")) for p in r["policies"][:2]]])
        m=v.memory(r);sn=[s for _,s in r["snapshots"] if s["VmRSS"]]
        if sn:
            last=sn[-1]
            resource.append([k,m["samples"],fmt(m["peak_rss_mib"]),fmt(max(i["Pss"] for i in sn)/1024),
                        last["minor_faults"],last["major_faults"],max(i["swap_kib"] for i in sn),
                        max(i["Threads"] for i in sn),max(i["fd"] for i in sn),r["mem_before_kib"],r["mem_after_kib"]])
    yield table(["Сценарий","План PCM, с","Записано, с","Завершено, с","Fed, отсчётов","Exit","Исход","TP/FN/FP по правилам"],run_rows)
    yield table(["Сценарий","Init, мс","Steady wall, с","Весь процесс и обвязка, с","RTF","RTF с init","CPU-с","% одного ядра","Decode n","Decode p50/95/99/max, мс","Блок p95, мс"],time_rows)
    yield table(["Paced","Pipe размер, байт","Pipe max, байт","EAGAIN","Backlog max, отсч.","Очередь p95/p99/max, мс","Подача p95, мс","Чтение p95, мс","Выдача → приём p95, мс","Медиана последних 5 с, мс","Остаток, отсч."],pressure)
    yield table(["Paced","Первое PCM / фактическая доставка p95, мс","Стабильное PCM / фактическая доставка p95, мс"],lat)
    yield ("Задержка решения относится к концу размеченного слова. Время получения — монотонные часы независимого читателя. "
           "Положение в PCM само по себе не измеряет доставку. В offline-режиме wall-clock метрика решения не применяется. "
           "P95 публикуется от 20 наблюдений и p99 от 100. Отсутствующая метрика показана как «н/д». "
           "Время отдельного вызова Decode и время обычного 20-мс блока учитываются раздельно; полная точка старта и завершения каждого Decode в общие артефакты не передаётся.")
    yield "## Память, ограничения и свободное место"
    yield table(["Сценарий","Снимки","Peak RSS, MiB","Max sampled PSS, MiB","Minor faults¹","Major faults¹","Swap peak², KiB","Threads max","FD max","MemAvailable до, KiB","После, KiB"],resource)
    yield ("¹ Последний доступный снимок процесса. ² Максимум на снятых снимках. Полные временные ряды RSS, PSS, "
           "anonymous, private dirty, CPU ticks и FD сохранены в native-measurements.json. Cgroup charge, RSS и PSS имеют разный смысл. "
           "Часовой тренд рассчитывается после 300 с прогрева.")
    m=summary["memory"]
    if "Pss" in m:
        yield table(["После 300 с прогрева","Медиана, MiB","Изменение, MiB","Наклон, MiB/мин"],
                    [[k,fmt(m[k]["median_mib"],3),fmt(m[k]["delta_mib"],3),fmt(m[k]["slope_mib_min"],8)] for k in ("VmRSS","Pss")])
    wall_over=[100*(rows["observed"+str(i)]["finish"][3]/rows["baseline"+str(i)]["finish"][3]-1) for i in range(3)]
    yield ("В трёх парных ускоренных прогонах исходный и инструментированный ELF дали одинаковые позиции у первых трёх правил. "
           f"Изменение wall time на одинаковом dense PCM — {', '.join(fmt(n,2)+'%' for n in wall_over)} "
           f"(медиана {fmt(st.median(wall_over))}%). Это три наблюдения на одном стенде.")
    caprows=[]
    for limit,steps in native["caps"].items():
        for k,cap in steps.items():
            if "unavailable" in cap:
                caprows.append([limit,k,"н/д","н/д","н/д","н/д",cap["unavailable"]]);continue
            caprows.append([limit,k,fmt(cap["peak"]/1048576) if cap["peak"] is not None else "н/д",cap["current"],
                            cap["memory_events"]["oom_kill"],cap["cpu_stat"].get("nr_throttled") if cap["cpu_stat"] else "н/д",
                            rows[k]["reason"]])
    yield table(["Child cgroup, MiB","Сценарий","Peak charge, MiB","Current после, байт","OOM kill","nr_throttled","Исход"],caprows) if caprows else "Отдельные cgroup-прогоны не выполнены."
    yield ("Инкрементальная charge ограниченного процесса зависит и от уже прогретого page cache VM. В бюджет физической "
           "колонки входят пиковая резидентная память и холодный старт на её реальной ФС, под нагрузкой штатного звука. "
           "Условный расчёт ниже вычитает новые потребители из уже измеренного MemAvailable, с резервом max(32 MiB, 15% RAM). "
           "В таблице MemAvailable предполагается равным половине RAM, новые потребители — 20 MiB. Это иллюстрация чувствительности.")
    peak=max((x["Pss"]/1024 for r in rows.values() for _,x in r["snapshots"]),default=None)
    yield table(["Гипотетическая RAM, MiB","Гипотетический MemAvailable","Резерв, MiB","Доступно детектору, MiB",f"Запас относительно измеренного пика PSS {fmt(peak)} MiB"],
                [[n,n/2,fmt(max(32,.15*n)),fmt(n/2-20-max(32,.15*n)),
                  fmt(n/2-20-max(32,.15*n)-peak) if peak else "н/д"] for n in (128,192,256,512)])
    cold=[rows["baseline"+str(i)]["init"][0] for i in range(3)]
    yield (f"У трёх отдельных процессов исходного детектора время инициализации составило {', '.join(fmt(x/1000,3) for x in cold)} с. "
           "Источник начинал поток только после READY и проверки загруженных библиотек. Эти прогоны не доказывают сохранение речи "
           "во время старта модели. Одна секунда допустимой очереди меньше измеренного холодного старта; "
           "для режима загрузки по требованию понадобился бы отдельный опыт.")
    files=deploy["files"];logical=sum(i[1] for i in files.values());allocated=sum(i[2] for i in files.values())
    yield table(["Минимальный файл","Логические байты","Выделено на ФС VM","SHA-256"],[[n,i[1],i[2],i[0]] for n,i in sorted(files.items())])
    yield (f"Итого {logical:,} логических байт и {allocated:,} байт на этой ФС. Размещение старого и нового комплектов одновременно "
           f"потребует минимум {2*logical:,} логических байт плюс временная распаковка, notices, настройки и резерв. "
           "Общий размер NAND не определяет пригодность конкретного раздела. Нужны свободные байты, inode и эксплуатационный резерв именно там. "
           "Архивы загрузки, их размеры и хеши, версии компилятора, источники и порядок восстановления комплекта даны в deployment-manifest.json. "
           "Пакет для установки на устройство не выпускался.")
    yield "## Обращения, сохранение команды и сбои"
    yield (f"На 42 лексических вырезках результат указан в строке lexical42. Экспозиция отрицательного FLEURS — "
           f"{(rows.get('fleurs',{}).get('completed',0)/16000):.2f} с текущей проверки. Исходная выборка — 152 записи, "
           "1801,62 с независимого звука, число дикторов неизвестно. Повтор на другой машине не увеличивает знаменатель. "
           "При нуле событий верхняя односторонняя 95% пуассоновская граница около 5,99/ч. "
           "p01 и p02 — два упоминания, один голос. Первое и стабильное совпадения внутри фразы являются ложными адресными "
           "активациями при соответствующем правиле. Начальный токен сам по себе не отличает команду от реплики о человеке. "
           "Новых записей с разрешением и разметкой адресности не получено. Политика начального стабильного токена заморожена до опыта.")
    live=address["live"]
    h=live["outcome"]
    yield (f"Отдельный процесс получил событие до EOF и проверил SHA-256 {h['received']} отсчётов на интервале "
           f"[{h['first']}, {h['final_sample']}). Условное начало команды — {h['command_start']}, кандидат — {h['candidate']}, "
           f"подтверждение — {h['confirmed']}. Перед началом сохранено ещё {fmt(h['extra_leading_samples']/16)} мс. "
           f"Полезная ёмкость кольца — {h['ring_payload']} байт, измеренный размер объекта с буфером — {h['ring_object_bytes']} байт. "
           f"Диспетчеризация consumer заняла {fmt(h['consumer_start_dispatch_ms'])} мс. "
           "Сессия обрабатывает только ограниченную историю PCM. Независимый процесс сверяет session/event ID, "
           "абсолютный offset и последовательность по реальному pipe с дробными чтениями и записями. "
           "Сохранение начала проверено по хешу непрерывного ожидаемого диапазона; ожидание медленного потребителя ограничено. "
           "Guard задан интервалом. Синтетический маркер не заменяет естественную команду, а транспортная защита не проверяет акустический эхоканал.")
    yield ("straddle0 принудительно сохраняет поток до 20-секундной границы при выключенном endpoint, straddle1 сохраняет штатный endpoint. "
           "При принудительном разрыве посередине слова получен один пропуск. Штатный endpoint сохранил обнаружение того же слова. "
           "В отдельном guard-handoff замена продолжения сразу после конца имени убрала стабильное событие. "
           "Это ограничение детектора для такой склейки. Успешный live-тест использовал неизменённый контекст имени, а за ним маркер. "
           "В slow очередь превысила 16 000 отсчётов и процесс был остановлен. После перезапуска слово найдено вновь. "
           "Один нечётный байт PCM отвергнут с exit 2.")
    yield ("Предлагаемый контракт следующего прототипа: единственный владелец capture/кольца, session ID и возрастающий event ID. "
           "Кандидат, подтверждение и выдача содержат абсолютные позиции PCM. Consumer получает start, последовательные PCM-блоки "
           "с проверяемыми смещениями и EOF. Таймаут записи завершает сессию. После guard ожидается новая гипотеза. "
           "Постоянное хранение звука не требуется.")
    yield "## Воспроизведение и пределы применимости"
    yield ("Ветка codex/phase3-4-native-arm-validation-20261129. В базовом дереве 2f129721e89ab0136a92df93420188ec539bfc6f "
           "сохранены выборка, ядро inference, модель, rootfs и строгий ABI-аудитор. В build_inputs.py создаётся отдельный observed ELF, "
           "который добавляет только числовую телеметрию позиции и partial. Первый эталонный executable имеет отдельную сверку SHA. "
           "Нативные измерения на GitHub используют штатный загрузчик Ubuntu с проверенными по фактическим отображениям SDK. "
           "Прогоны под штатными библиотеками OTA обозначены отдельно. Python и QEMU относятся к диагностике и инструментам сборки. "
           "Для локального воспроизведения на разрешённой одноразовой ARM Linux VM использовать этапы workflow с prepare_arm.sh, "
           "references.py, benchmark.py audit, benchmark.py measure, live.py и supplement.py. "
           "Отрицательный контроль запускается с тем же декодером, которым подготовлен эталон. Полный набор зависимостей задан в workflow.")
    yield table(["Проверка OTA 44.90","Capsule-14","Capsule-15"],[
        ["Строгая проверка каждого из пяти ELF","5/5","5/5"],["Короткий QEMU smoke на ARM64 VM","FAIL, exit 127","FAIL, exit 127"],
        ["Короткий QEMU smoke на x86-64 VM, тот же SHA-256","PASS","PASS"]])
    yield ("На ARM64 VM загрузчик сообщил об отсутствующем символе GLIBC_PRIVATE _dl_audit_symbind_alt в libc. "
           "Путь из сообщения соответствует multiarch-каталогу ARM Ubuntu; конкретный inode этого неудачного запуска не регистрировался. "
           "Отдельный короткий контроль на x86-64 подтвердил ожидаемое событие с обоими OTA. "
           "Данные времени и памяти получены от процесса с загрузчиком Ubuntu ARM64; они не измеряют работу штатного окружения MRC01.")
    yield table(["Дополнительный опыт / отдельная VM","Runner","CPU implementer/part","MemTotal","Квота CPU"],[
        [name,env["label"],env["implementer"]+"/"+env["cpu_part"],env["mem_total_kib"],env["quota"]] for name,env in sorted(native["supplement_platforms"].items())])
    yield ("Для contention процесс нагрузки конкурировал на том же логическом CPU (25 мс вычислений за цикл около 100 мс). "
           "При испытаниях memory.max запускался отдельный процесс с memory.swap.max=0. Контроллеры и счётчики каждой VM "
           "приведены в native-measurements.json. Тепловая телеметрия, ALSA и нагрузка штатной прошивки остаются неизвестными. "
           "У B из PHASE 3.3 было 13/42 стабильных лексических попаданий против 40/42 у A. "
           "В 12 испытаниях с лимитом памяти обработан весь PCM без OOM. На облачной VM ресурсный блокер не выявлен. "
           "Данных о ресурсном бюджете экземпляра владельца нет. B1/B2 отложены.")
    yield ("Исходные записи p01–n03 из Tatoeba (fjay69, EugeneGS, CC BY 4.0). Источники вырезок — Dark Spirit, Yariktut "
           "и Леонид Михайлов. Для FLEURS использована фиксированная русская test-часть с исключением точного слова; "
           "популяционная точность и длительная частота ложных активаций остаются открытыми. "
           "[42 вырезки](https://huggingface.co/datasets/noki1928/russian-wake-word-alisa-real-cc/tree/9400c8d399bd283ba2695c46592c60bf183554e1) · "
           "[FLEURS](https://huggingface.co/datasets/google/fleurs/tree/70bb2e84b976b7e960aa89f1c648e09c59f894dd).")
    yield table(["Источник","Запуск","Commit","Артефакт","SHA-256 ZIP"],[
        [key,pin[0],pin[1],source_link(pin[0],pin[2]),pin[4]] for key,pin in {**refpins(origins),**origins["phase34"]}.items()])
    yield ("Полные манифесты исторических источников проверены исходными валидаторами. В origins.json сохранены отдельные "
           "исходные host jobs PHASE 3.3. Привязка итогового ZIP к run и его внешний digest проверяются отдельной задачей после загрузки. "
           f"Число выполнений старых регрессионных тестов — {sum(s['ran'] for s in reg['legacy'])}. PHASE 3.3 — 11 разных методов и "
           f"{sum(s['ran'] for s in reg['phase33'])} выполнений. Новые регрессии стенда — {reg['phase34']['ran']}, пропусков {reg['phase34']['skipped']}. "
           "В финальном CI перед публикацией выполняются ещё 9 тестов на целостность пакета, сохранение неудачных статусов и подмену доказательств.")
    yield ("Сверка git diff --check выполнена от исходного commit. В diff относительно него только новые файлы. "
           f"Tree базовой версии {origins['tree']}, commit отчёта {origins['report_commit']}. "
           "Локальная git status --short до финальной сборки содержала прежние два отчёта PHASE-2A, run6-artifacts и run6-full.log. "
           "Отдельная задача проверяет уже скачанный итоговый ZIP. Внешний SHA этого ZIP хранится в GitHub и сопроводительной выдаче.")
    yield table(["Ранее неуспешные запуски","Установленное ограничение"],[
        ["46305224500","Недостаточно прав для заголовка ELF PID 1. Повтор использовал ограниченное чтение 20 байт."],
        ["46305599276, 46305874603","Подготовка x86 build tools внутри ARM VM. Исправлены способ запуска и ссылки загрузчика приватного build-root."],
        ["46306510213, 46306688990","Wrapper захватывал shared object GCC. Исключены библиотеки плагина GCC."],
        ["46306832745","Короткий OTA smoke на ARM VM не завершился. Разбор и контроль приведены выше."],
        ["46307057798, 46309771623","Исправлены тестовая фикстура неверного provider и глубина checkout отдельной live-задачи."],
        ["46309628681","Сохранены завершённые измерения часа. Системный декодер изменил эталон FLEURS; сравнение SHA остановило этап."],
        ["47508052147","Первый дополнительный отрицательный контроль отклонён по CPU class. Функциональная проверка вынесена в отдельный запуск."]])
    yield ("**Рекомендация.** Перед изменением рабочего ассистента нужен разрешённый стенд Cortex-A35, затем отдельные "
           "естественные обращения и команды без паузы. При подтверждённом ресурсном ограничении сначала локализовать его "
           "на том же PCM и CPU. Выгрузка модели или переключение на VAD требуют самостоятельной проверки потерь и задержки. "
           "План будущей аппаратной проверки приложен отдельно. Фаза завершается на диагностических результатах.")
    yield "## Итоговые статусы\n\n~~~text\n"+"\n".join(k+": "+v for k,v in status.items())+"\n~~~"


def refpins(origins):
    return {k:origins["pins"][k] for k in ("p2d","p3","p31","p32","core","lexical")}
