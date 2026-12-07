# ThreatLab — лабораторная работа № 6

Учебная модель угроз и нарушителя университетского портала «Орбита».
Программа работает локально на Python 3.11+ без внешних зависимостей и сетевых запросов.

## Запуск

```bash
cd threat_lab
python -m programs.main --mode all
python -m unittest discover -s tests -v
python -m programs.run_tests
```

Последняя команда сохраняет протокол с ожидаемыми и фактическими результатами в
`threat_lab/reports/tests.txt`. Для включения свежей сводки тестов в итоговый отчёт
повторите `python -m programs.main --mode all`.

## Содержимое

- [Исходный Python-проект](threat_lab/) и [техническое описание](threat_lab/README.md).
- [Отчёт Word](Отчёт%20ЛР6%20—%20Писарев%20Горшков.docx).
- [Инструкция для сдачи и демонстрации](Начать%20здесь.txt).
- [Архив комплекта](Лабораторная%20работа%206%20—%20комплект.zip).
- [Модель угроз](threat_lab/documents/threat_model.json),
  [модель нарушителя](threat_lab/documents/actor_model.json),
  [паспорт системы](threat_lab/documents/system_scope.txt).
- [Автоматический итоговый отчёт](threat_lab/reports/final_report.txt),
  [план мер и уточнений](threat_lab/reports/remediation_plan.json),
  [теоретические ответы](threat_lab/documents/theory_answers.txt).
- [Протокол 43 тестов](threat_lab/reports/tests.txt),
  [дефекты и эксперименты](threat_lab/reports/experiments.json).

Исходное задание, HTML-лекция и заметки также сохранены в корне репозитория.
Служебные изображения проверки вёрстки и временные файлы не включены.

## Результат учебного набора

Для восьми сценариев до мер: 4 `confirmed`, 2 `unknown`, 2 `blocked`.
После мер: 1 `confirmed`, 2 `unknown`, 5 `blocked`. Все 43 теста пройдены.

Данные и проверки мер относятся к локальному вымышленному макету. Статусы путей
не являются нормативным заключением или проверкой реальной инфраструктуры.
