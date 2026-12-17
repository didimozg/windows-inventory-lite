# Windows Inventory Lite

[![Release](https://img.shields.io/github/v/release/didimozg/windows-inventory-lite?display_name=tag)](https://github.com/didimozg/windows-inventory-lite/releases)
[![CI](https://img.shields.io/github/actions/workflow/status/didimozg/windows-inventory-lite/ci.yml?branch=feature/windows-inventory-only&label=CI)](https://github.com/didimozg/windows-inventory-lite/actions/workflows/ci.yml)
[![License](https://img.shields.io/github/license/didimozg/windows-inventory-lite)](./LICENSE)

Windows Inventory Lite **2.5.4**. Ветка `feature/windows-inventory-only` содержит инвентаризацию и управление Windows-агентом. Сервер, панель и клиенты используют общую версию проекта.

## Назначение

Клиент собирает аппаратные характеристики, сведения об ОС и установленном ПО, состояние активации и настроенные ключи лицензий. Сервер хранит JSON-отчёты и показывает разделы Clients, Hardware, Software и Licenses. Через AD он получает описания компьютеров и список машин для развёртывания агента.

Сохранены установка и удаление Windows-агента через WinRM и GPO, плановые обновления агента и его самообновление. Инвентаризация установленного ПО работает. Из этой ветки удалены Linux-клиенты, SSH-развёртывание, WSUS, каталоги обновлений и установка стороннего ПО.

## Учёт оборудования

В разделе **Assets** доступны карточки оборудования, инвентарные номера, рабочие места и кабинеты, ответственные и история назначений/возвратов. Создай рабочее место, добавь оборудование вручную или из отчёта ПК/монитора и закрепи его за рабочим местом или человеком. Удаление отчёта и сбой сбора данных не удаляют карточку. Клиенты 2.4.0 совместимы с новым разделом. API, ограничения и резервное копирование описаны в [документации реестра](docs/equipment-register.md).

## Требования

- Сервер: Windows и .NET Framework 4.8.
- Клиент: отдельные сборки для .NET Framework 3.5 и 4.0.
- Машина установки и сборки: Windows PowerShell 5.1, встроенный компилятор C#; для службы и брандмауэра нужны права администратора.
- Для развёртывания: WinRM либо сценарий запуска компьютера в GPO. IIS, база данных и сборка frontend не нужны.

Для разработки и браузерных тестов нужны Node.js 24 и npm. Установленным службам Node.js не требуется.

## Быстрый старт

В PowerShell от администратора:

```powershell
.\src\Build-Server.ps1
$token = Read-Host 'Ingestion token (use the same value on clients)'
$admin = Get-Credential -UserName 'inventory-admin' -Message 'Dashboard administrator'
.\src\Install-Server.ps1 -ListenPrefix 'http://+:8080/' -OpenFirewall -Token $token -WebUsername $admin.UserName -WebPassword $admin.GetNetworkCredential().Password
```

Откройте `http://<server>:8080/`. Перед передачей паролей через недоверенную сеть настройте HTTPS. Если учётные данные дашборда не заданы, первичная настройка доступна с самого сервера через `http://localhost:8080/`.

На Windows-клиенте укажите тот же токен:

```powershell
$token = Read-Host 'Server ingestion token'
.\src\Install-Client.ps1 -ServerUrl 'http://<server>:8080/api/v1/inventory' -Token $token -IntervalHours 6
```

Для GPO используйте `src/New-ClientGpoPackage.ps1` и `deploy/client/Deploy-ClientGpo.ps1`. Токен регистрации позволяет получить индивидуальный токен, не размещая общий токен в SYSVOL. Интерактивные сценарии установки и удаления доступны через `src/Install-Wizard.ps1`.

## Пилот сбора мониторов

Агент собирает производителя, модель и приблизительную диагональ, если монитор передаёт сведения EDID. Данные доступны в раскрытой карточке компьютера в Clients и в сводке Hardware > Monitors с количеством устройств и списком компьютеров. Ошибка сбора отличается от успешной проверки без активных мониторов.

Локальная проверка без отправки отчёта и изменения служб:

```powershell
.\build\WindowsInventoryLiteClient-net40.exe --monitor-pilot
```

Для компьютеров с .NET Framework 3.5 используйте сборку net35. Код завершения 0 означает успешный сбор сведений; 2 означает частичные или недоступные данные. Пилот включает диагностику WMI и резервного чтения EDID подключённых устройств. Ограничения описаны в [технической документации](./docs/monitor-inventory.md).

## Настройки и переход на эту ветку

Настройки задаются параметрами установщиков, аргументами клиента и `server-config.json`. В `.env.example` перечислены переменные токенов клиента; dotenv-файлы приложение не загружает.

Удалённые API и фоновые задания больше не работают. Обновление не удаляет существующие каталоги данных. Старые параметры игнорируются, а установщик сервера исключает настройки удалённых функций при сохранении конфигурации. Текущие сборки имеют версию 2.5.4; клиенты 2.4.0 совместимы с новым реестром оборудования. В ответе инвентаризации сохранено поле `config.update.version` вместе с версиями отдельных сборок, чтобы ранее установленные агенты могли обнаружить своё обновление.

Документация: [API](./docs/api-reference.md), [параметры](./docs/parameters-reference.md), [доступ и защита данных](./docs/threat-model.md), [подпись самообновлений](./docs/self-update-signing.md), [память сервера](./docs/server-memory.md), [история версий](./CHANGELOG.md). Записи CHANGELOG до 2.0.0 описывают полнофункциональные выпуски основной линии.

При временном сетевом сбое клиент делает три повторные попытки отправки сохранённого отчёта. При изменении токенов повторное развёртывание перезапускает службу. Задержки, обработка постоянных ошибок и ограничения остановки описаны в [документации доставки отчётов](docs/client-delivery.md).

Подтверждение обновлений, выбор учётных данных, замеры памяти, резервное копирование, псевдонимы производителей мониторов и браузерные тесты описаны в [документации эксплуатации](docs/reliability-operations.md).

## Проверка

```powershell
Import-Module Pester
Invoke-Pester .\tests
.\src\Build-Server.ps1
.\build\WindowsInventoryLiteServer.exe --self-test
.\build\WindowsInventoryLiteClient-net35.exe --self-test
.\build\WindowsInventoryLiteClient-net40.exe --self-test
node tests/dashboard-logic.test.js
node tests/dashboard-styles.test.js
```

Node.js и Pester нужны для разработки и тестов; установленным службам они не требуются. Файлы `.csproj` вызывают те же сценарии сборки и включают все C#-файлы.

## Лицензия

[MIT](./LICENSE). Copyright (c) 2026 didimozg.

## Благодарности

Исходный проект реализован с использованием [Claude Code](https://claude.com/claude-code), [obra/superpowers](https://github.com/obra/superpowers), [affaan-m/ECC](https://github.com/affaan-m/ECC) и [anthropics/skills](https://github.com/anthropics/skills). Исходные упоминания сохранены.
