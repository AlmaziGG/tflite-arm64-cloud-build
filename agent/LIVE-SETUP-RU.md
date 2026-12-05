# Локальный запуск СКАТ на тестовом Linux

Ветку проверяют на Linux x86-64 и ARM64. На Windows команды подготовки ключей ниже работают в PowerShell, а исполняемый стенд с Sherpa и проверкой POSIX-прав требует отдельной уже доступной Linux-среды. Установки WSL для этой проверки не требуется. Физическая колонка исключена из процедуры.

## Сборка и бесплатная проверка

В клоне feature-ветки откройте корневой каталог. Нужны Git, Go 1.27.4, Python 3.12, GNU C++, curl и gh с доступом на чтение артефактов. Для Linux x86-64 команды ниже скачивают только публичные, закреплённые источники и выполняют тесты. Секреты провайдеров на этом этапе не нужны.

```bash
go -C agent test -count=1 ./...
python3 scripts/p4/lab.py base
GITHUB_SHA="$(git rev-parse HEAD)" python3 scripts/p4/lab.py host
export LD_LIBRARY_PATH="$PWD/work/p32/sherpa-onnx-v1.13.8-linux-x64-shared/lib"
MODEL_DIR="$(cat work/p32/model-dir)"
work/p4/skat-agent --version
work/p4/skat-agent --self-test
work/p4/skat-agent --mode mock --check-config
work/p4/skat-agent --mode mock --detector "$PWD/work/p4/skat-wake" --model-dir "$MODEL_DIR" --policy anywhere --wav work/p4/lexical.wav --output /tmp/skat-new-reply.wav
```

Выход должен быть **новым** файлом. Заглушка ASR возвращает размеченный тестовый вопрос. HTTP-сервер проверяет, что этот вопрос дошёл до DeepSeek-клиента, а TTS получил текст ответа. Тестовый WAV содержит тишину длительностью 100 мс. Для обычного применения выбран stable-initial. Режим anywhere допускается только для mock-опыта с упоминанием. По умолчанию запись воспроизводится по времени в файловый либо пустой выход. Акустическое воспроизведение требует будущего sink.

## Подготовка реальных сервисов владельцем

1. В [DeepSeek Platform](https://platform.deepseek.com/api_keys) создайте отдельный ключ разработки. Проверьте баланс самостоятельно. Модель агента — `deepseek-flash`, до 256 выходных токенов, мышление отключено. [Модели и актуальные цены](https://api-docs.deepseek.com/quick_start/pricing/).
2. Для каталога KZ заведите сервисный аккаунт с ролями `ai.speechkit-stt.user` и `ai.speechkit-tts.user`. Ограничьте ключ scopes `yc.ai.speechkitStt.execute` и `yc.ai.speechkitTts.execute`. В этой версии агент поддерживает API key сервисного аккаунта. Доступность голоса alena и оплата по аккаунту требуют живой проверки. [Аутентификация SpeechKit](https://yandex.cloud/ru-kz/docs/speechkit/concepts/auth) · [Управление ключами](https://yandex.cloud/ru-kz/docs/iam/operations/authentication/manage-api-keys) · [Тариф](https://yandex.cloud/ru-kz/docs/speechkit/pricing).
3. Вводите ключи в локальную интерактивную оболочку. Пример .env.example только перечисляет имена. Агент не загружает файл автоматически. Отключите shell tracing, держите ключи вне Git и CI.

```bash
read -rsp 'Yandex API key: ' YANDEX_API_KEY; echo
read -rsp 'DeepSeek API key: ' DEEPSEEK_API_KEY; echo
export YANDEX_API_KEY DEEPSEEK_API_KEY YANDEX_REGION=kz DEEPSEEK_MODEL=deepseek-flash
work/p4/skat-agent --mode live --check-config
```

В PowerShell 7 задайте значения для текущего процесса и выполните автономную проверку конфигурации Windows-сборкой:

```powershell
$env:YANDEX_API_KEY = Read-Host -MaskInput 'Yandex API key'
$env:DEEPSEEK_API_KEY = Read-Host -MaskInput 'DeepSeek API key'
$env:YANDEX_REGION = 'kz'
go -C agent run . --mode live --check-config
```

Проверка конфигурации не делает сетевого запроса и не подтверждает полномочия ключа. Среда Linux, в которой запускается живой тест, должна иметь верные часы и доверенные системные CA. Передачу переменных между Windows и Linux владелец организует отдельно.

## Одноразовое разрешение на один WAV и один ответ

Для живого запуска владелец отдельно согласует запись, передачу речи и текста, регион, модель и бюджет. Разрешение на этой фазе отсутствует. По умолчанию live-запросов нет. Первая реализация ограничивает запуск **одним** обращением, одной попыткой каждого сервиса, без повторов. WAV PCM16 mono 16 kHz, до 4 MiB. Префикс и команда вместе до 20 с. Полный ответ до 1200 символов. Пример файла ниже требует заполнения после проверки тарифа. Нулевые цены блокируют запуск.

Вне репозитория создайте приватный каталог и JSON-файл с правами 0600. Внесите SHA-256 точных байтов WAV, время UTC менее чем на час вперёд, согласованные флаги и два консервативных тарифа с округлением за полные 20 с ASR и 1200 символов TTS. Если тариф или разрешение неизвестны, остановитесь до уточнения. Для DeepSeek зарезервирован верхний предел 0,01 USD на один ограниченный запрос при проверенных ценах; при изменении тарифов нужна повторная проверка. Не указывайте в grant ключи или тексты.

```json
{"WAVSHA256":"","Region":"kz","AllowAudio":false,"AllowCharges":false,"Expires":"2000-01-01T00:00:00Z","MaxSpeechKZT":100,"ASR20sKZT":0,"TTS1200KZT":0,"MaxDeepSeekUSD":0.10}
```

Команда ниже предназначена для отдельно согласованного запуска. Маркер .used атомарно расходует разрешение до первого сетевого обращения, включая неудачный запуск. Новый grant требует нового решения владельца. Ограничения агента не устанавливают лимит счёта облака.

```bash
work/p4/skat-agent --mode live --policy initial --detector "$PWD/work/p4/skat-wake" --model-dir "$MODEL_DIR" --wav "$APPROVED_WAV" --grant "$PRIVATE_GRANT" --output "$NEW_REPLY_WAV"
unset DEEPSEEK_API_KEY YANDEX_API_KEY
```

Критерии успеха — локальное событие до EOF, непустой финальный ASR, ответ DeepSeek, валидный новый WAV SpeechKit и ожидаемая речь при прослушивании владельцем. Без активации запросов не будет. Для проверки намерения сначала отдельно разметьте начало/конец имени и команды, прямое обращение и парное упоминание теми же голосами. Соберите минимум по три вызова от двух согласившихся дикторов, в том числе команды без паузы. Файлы и стенограммы оставьте у владельца. Проверяйте выписку провайдеров отдельно, не повторяйте прерванный запрос автоматически.
