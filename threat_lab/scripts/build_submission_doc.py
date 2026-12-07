"""Optional DOCX submission builder; analysis itself has no third-party dependencies."""
import json
from pathlib import Path
from docx import Document
from docx.shared import Cm, Pt, RGBColor
from docx.enum.text import WD_ALIGN_PARAGRAPH
from docx.oxml import OxmlElement
from docx.oxml.ns import qn

ROOT=Path(__file__).resolve().parents[1]
OUT=ROOT.parent/'Отчёт ЛР6 — Писарев Горшков.docx'
def read(path):return json.loads((ROOT/path).read_text(encoding='utf-8-sig'))
data={name:read(f'data/{name}.json') for name in ['system','actors','evidence','scenarios','controls','sources']}
model=read('documents/threat_model.json'); plan=read('reports/remediation_plan.json');audit=read('reports/experiments.json');test=read('reports/test_summary.json')
doc=Document();section=doc.sections[0]
section.page_width=Cm(21);section.page_height=Cm(29.7)
section.top_margin=section.bottom_margin=Cm(2);section.left_margin=Cm(3);section.right_margin=Cm(1.5)
for name in ['Normal','Title','Heading 1','Heading 2','Heading 3','Caption']:
 style=doc.styles[name];style.font.name='Times New Roman';style.font.color.rgb=RGBColor(0,0,0)
 style.font.size=Pt(12 if name=='Normal' else 16 if name in ['Title','Heading 1'] else 13)
 style.element.get_or_add_rPr().rFonts.set(qn('w:eastAsia'),'Times New Roman')
 for fontattr in ('asciiTheme','hAnsiTheme','eastAsiaTheme','cstheme'):
  style.element.get_or_add_rPr().rFonts.attrib.pop(qn('w:'+fontattr),None)
 style.paragraph_format.space_after=Pt(6)
 style.paragraph_format.line_spacing=1.1
 if name.startswith('Heading'):style.paragraph_format.keep_with_next=True
for border in doc.styles['Title'].element.xpath('./w:pPr/w:pBdr/w:bottom'):border.set(qn('w:val'),'nil')
footer=section.footer.paragraphs[0];footer.alignment=WD_ALIGN_PARAGRAPH.CENTER
field=OxmlElement('w:fldSimple');field.set(qn('w:instr'),'PAGE');footer._p.append(field)

def p(text,style=None):
 para=doc.add_paragraph(text,style)
 para.paragraph_format.widow_control=True
 return para

def h(text,level=1):return doc.add_heading(text,level)
def page():doc.add_page_break()
def table(headers,rows,widths=None):
 t=doc.add_table(rows=1, cols=len(headers));t.style='Table Grid';t.autofit=False
 for i,value in enumerate(headers):t.rows[0].cells[i].text=str(value)
 repeat=OxmlElement('w:tblHeader');repeat.set(qn('w:val'),'true');t.rows[0]._tr.get_or_add_trPr().append(repeat)
 for row in rows:
  cells=t.add_row().cells
  for i,value in enumerate(row):cells[i].text=str(value)
 for ri,row in enumerate(t.rows):
  no_split=OxmlElement('w:cantSplit');row._tr.get_or_add_trPr().append(no_split)
  for i,cell in enumerate(row.cells):
   if widths:cell.width=Cm(widths[i])
   for para in cell.paragraphs:
    para.paragraph_format.space_after=Pt(4);para.paragraph_format.line_spacing=1.0
    for run in para.runs:run.font.size=Pt(10.5);run.bold=ri==0
   if ri==0:
    shade=OxmlElement('w:shd');shade.set(qn('w:fill'),'E7E6E6');cell._tc.get_or_add_tcPr().append(shade)
 return t

for text in ['МИНИСТЕРСТВО НАУКИ И ВЫСШЕГО ОБРАЗОВАНИЯ','РОССИЙСКОЙ ФЕДЕРАЦИИ','НОВОСИБИРСКИЙ ГОСУДАРСТВЕННЫЙ','ТЕХНИЧЕСКИЙ УНИВЕРСИТЕТ','ФАКУЛЬТЕТ БИЗНЕСА','Кафедра экономической информатики']:
 para=p(text);para.alignment=WD_ALIGN_PARAGRAPH.CENTER
p('');p('')
for text in ['ОТЧЁТ ПО ЛАБОРАТОРНОЙ РАБОТЕ № 6','Модель угроз и нарушителя','ThreatLab. Портал «Орбита»']:
 para=p(text,'Title');para.alignment=WD_ALIGN_PARAGRAPH.CENTER
p('По дисциплине «Информационная безопасность и защита информации»').alignment=WD_ALIGN_PARAGRAPH.CENTER
p('');p('Выполнили: студенты группы ФБИ–31\nПисарев М. И., Горшков Р. С.\nПроверил: Маршев Н. А.').alignment=WD_ALIGN_PARAGRAPH.RIGHT
p('');p('Новосибирск, 2026').alignment=WD_ALIGN_PARAGRAPH.CENTER
page();h('1. Цель и исходные материалы')
p('Разработан автономный ThreatLab: программа формирует модель нарушителя, анализирует восемь сценариев, объясняет переходы, сравнивает меры и создаёт план действий. Для текущего набора до мер получено 4 confirmed, 2 unknown и 2 blocked; после мер — 1 confirmed, 2 unknown и 5 blocked. Пройдены все '+str(test['tests'])+' автоматических теста.')
p('Работа выполнена по методическому руководству «Модель угроз и нарушителя» из папки лабораторной № 6. Указание № 5 на внутреннем титуле руководства рассматривается как редакционная неточность: комплект оформлен как лабораторная № 6 по имени файла и каталога.')
p('Изучены HTML-лекция, заметки для самостоятельного понимания, отчёты и задания лабораторных № 4–5, а также prompt.txt и prompt (1).txt. Источник функциональных требований — текущее задание. Его требование автономного Python 3.11+ со стандартной библиотекой определяет реализацию; серверная инфраструктура из прежних промптов для неё не требуется.')
p('ЛР4 описывает ООО «Кинетика Север», а текущее задание — университетский портал. Это разные учебные объекты. Старые идентификаторы сохранены в system.provenance без переименования прежних ИСПДн; новый портал имеет id ORB-PORTAL. Численность субъектов, УЗ и типы угроз прежнего объекта не перенесены.')
p('Отчёт ЛР5 содержит теоретические ответы о криптографии. Протоколов проверки хеширования, подписи и TLS именно портала не предоставлено, поэтому ими не подтверждаются его свойства. Входные true/false — заданные условия макета; null — вопросы. Verified-меры проверены на локальной модели политики доступа, не на действующем портале.')
h('Состав комплекта',2)
p('Исходный проект threat_lab, шесть JSON-наборов, автоматически созданные модели и паспорт, восемь трасс, итоговый TXT-отчёт, план уточнений и мер, протокол тестов, контрольные дефекты, четыре опыта, теоретические ответы и этот обзорный Word-отчёт. Аналитические документы создаются из одного набора данных.')
page();h('2. Теоретическая подготовка')
text=(ROOT/'documents/theory_answers.txt').read_text(encoding='utf-8-sig')
blocks=text.split('\n\n')
for block in blocks[1:]:
 lines=block.strip().splitlines()
 if not lines:continue
 if lines[0]=='ВОПРОСЫ ДЛЯ САМОПОДГОТОВКИ':
  page();h('3. Ответы для самоподготовки');
  for line in lines[1:]:p(line)
 elif lines[0][:1].isdigit():
  h(lines[0],2)
  for line in lines[1:]:
   para=p(line)
   if line.startswith('Источник:'):para.paragraph_format.keep_with_next=True
 else:
  for line in lines:p(line)
page();h('4. Паспорт и границы системы')
s=data['system'];p(f"{s['name']}. Идентификатор {s['id']}, версия {s['version']}, дата пересмотра {s['review_date']}. Владелец — {s['owner']}. Назначение — {s['purpose']}.")
p('В контуре: '+', '.join(s['boundaries']['included'])+'. Внешние компоненты: '+', '.join(s['boundaries']['excluded'])+'.')
for b in s['trust_boundaries']:p(b['id']+'. '+b['name']+'. '+b['checks']+'.')
h('Внешние зависимости',2)
for d in s['dependencies']:p(f"{d['id']}: {d['name']}; отвечает {d['owner']}.")
h('Реестр активов',2)
table(['ID и актив','Свойства, влияние','Владелец и последствие'],[[a['id']+' '+a['name'],', '.join(a['properties'])+'; '+a['impact'],a['owner']+'. '+a['consequence']] for a in s['assets']],[4.4,2.4,9.7])
h('Потоки данных и управления',2)
table(['Поток','Переход','Актив, граница, назначение'],[[f['id']+' '+f['name'],f['source']+' → '+f['target'],f['asset_id']+', '+f['boundary_id']+'. '+f['purpose']+'. Владелец: '+f['owner']] for f in s['flows']],[3.5,4,9])
p('Прослеживаемая связь: A02 «Заявления и личные сведения» → F02 «Чтение заявления» → TB02 «Приложение → хранилища» → владелец приёмного процесса. Недопустимое последствие — раскрытие сведений. Проверять принадлежность объекта необходимо до выдачи данных, даже при действительной сессии.')
h('5. Профили, условия и алгоритм')
for a in data['actors']:
 h(a['id']+'. '+a['role'],2)
 p('Положение: '+a['position']+'. Намерение: '+a['intent']+'. Возможности: '+', '.join(a['capabilities'])+'.')
 p('Знания: '+'; '.join(a['knowledge'])+'. Ресурсы: '+'; '.join(a['resources'])+'. Ограничения: '+'; '.join(a['limitations'])+'. Основания: '+', '.join(a['evidence_ids'])+'.')
h('Условия и основания',2)
p('В evidence.json '+str(len(data['evidence']))+' условий. Каждое содержит точный bool или null, основание, дату, область и владельца. Подробные основания сохранены в трассах; краткая сводка приведена ниже.')
table(['ID','Учебное условие','Значение'],[[e['id'],e['meaning'],json.dumps(e['value'])] for e in data['evidence']],[1.2,13.3,2])
h('Правила движка и мер',2)
p('Сначала проверяются структуры и ссылки. Движок последовательно соединяет условия шага логическим И, проверяет требуемые возможности и выдаёт новые права. После unknown права становятся возможными, но не гарантированными. Ложное обязательное условие последующего шага даёт blocked всей цепочке. Альтернативный интерфейс оформляется отдельным сценарием.')
p('Меры применяются к глубокой копии строго в области scenario_id + step_id + condition_id. Только verified-предотвращение с протоколом меняет условие. Planned и implemented не меняют путь; detect и recover фиксируются отдельно. Limit изменяет обоснованное остаточное последствие. Конфликтующие эффекты одного шага диагностируются до анализа.')
p('Все приоритеты заданы матрицей задания. При одинаковом приоритете карточки сортируются по id. Время запуска хранится отдельно от аналитической модели в run_status.json; модель, контрольные суммы и выводы воспроизводимы.')
page();h('6. Сценарии до и после мер')
table(['Сценарий','До','После'],[[c['scenario']['id']+' '+c['scenario']['name'],c['before']['status'],c['after']['status']] for c in sorted(model['cards'],key=lambda c:c['scenario']['id'])],[10.5,3,3])
p('Confirmed означает подтверждённую в учебном наборе цепочку; blocked — невозможный по модели обязательный переход; unknown — недостаток свидетельств. Эти статусы не являются официальной актуальностью угроз или оценкой вероятности.')
p('Каждая следующая карточка отражает исходную позицию, актив, шаги с основаниями, меру, остаточные ограничения и ответственное действие. Полные машинные трассы приведены в reports/traces/S01.json–S08.json.')
assets={a['id']:a for a in s['assets']}
for card in sorted(model['cards'],key=lambda c:c['scenario']['id']):
 page();sc=card['scenario'];h(sc['id']+'. '+sc['name'])
 p(f"Актив: {sc['asset_id']} «{assets[sc['asset_id']]['name']}»; свойство {sc['property']}; влияние {sc['impact']}. Источник {sc['source_type']}; профиль {sc['actor_id'] or 'не требуется'}.")
 p('Исходная позиция: '+card['actor']['position']+'. Возможности: '+(', '.join(card['actor']['capabilities']) or 'не требуются')+'.')
 p('Последствие для процесса: '+sc['consequence']+'.')
 p(f"До мер: {card['before']['status']}. После мер: {card['after']['status']}. Приоритет: {card['priority']}.")
 for index,step in enumerate(card['before']['trace']):
  after=card['after']['trace'][index]
  h(step['step_id']+'. '+step['action'],2)
  p('Требуются: '+(', '.join(step['requires']) or 'нет требований к навыкам')+'.')
  for f in step['conditions']:
   p(f"{f['id']}={json.dumps(f['value'])}: {f['meaning']}. {f['basis']} Область: {f['scope']}; владелец {f['owner']}; дата {f['checked_at']}.")
  p(f"До: {step['status']}. {step['reason']} После: {after['status']}. {after['reason']}")
 for effect in card['effects']:
  p(f"Мера {effect['id']} «{effect['name']}»: {effect['function']}, {effect['state']}; владелец {effect['owner']}. Проверка: {effect['test']}. Протокол: {effect['evidence'] or 'ещё не выполнен'}")
 if not card['effects']:p('Дополнительных мер для этого пути нет; основание исходного барьера сохранено в условиях.')
 p('Остаточное ограничение: '+card['residual_limitations']+' Последствие: '+card['residual_consequence']+'.')
 p(f"Отвечает: {sc['owner']}. Действие: {card['action']}; срок {card['due_date']}. Пересмотр: {sc['review_trigger']}. Трасса: reports/traces/{sc['id']}.json.")
page();h('7. Проверки, дефекты и опыты')
p(f"Выполнены {test['tests']} теста unittest. Ошибок: {test['errors']}; провалов: {test['failures']}; пропущено: {test['skipped']}. Протокол reports/tests.txt содержит вход, ожидаемое и фактическое значение. Для больших структур записаны контрольные суммы, а assertEqual сравнивает структуры полностью.")
p('Минимальные 24 случая задания покрыты тестами движка, валидатора и мер. Дополнительно проверены сохранение законного доступа, гарантированные и возможные права, область шага, ограничение последствий, объединение вопросов, коды ошибок и полное восстановление анализа. Восемь проверок локальной политики C01–C04 сохранены в reports/control_checks.json.')
h('Три контрольных дефекта',2)
for defect in audit['defects']:
 p(defect['defect']+': до исправления — '+str(len(defect['before']))+' диагностик; после — '+str(len(defect['after']))+'.')
 for e in defect['before']:p(f"{e['file']}, объект {e['object_id']}, поле {e['field']}, код {e['code']}: {e['message']}.")
p('Дефекты внесены в отдельные копии reports/defect_inputs. Исправление проверено повторной валидацией и анализом исходного набора; специальные исключения по идентификаторам сценариев в валидаторе отсутствуют.')
h('Четыре опыта с одним изменением',2)
for exp in audit['experiments']:
 p(f"{exp['id']}: {exp['changed_field']}: {json.dumps(exp['original'])} → {json.dumps(exp['changed'])}. {exp['explanation']}")
 diff=[f"{sid}: {exp['baseline'][sid]} → {state}" for sid,state in exp['result'].items() if state!=exp['baseline'][sid]]
 p('Изменение статусов: '+('; '.join(diff) if diff else 'нет; изменённое свидетельство не устраняет обязательный путь нарушения')+'.')
h('Сравнение функций мер для S02',2)
table(['Выбранная мера','Результат'],[[x['control'],x['status']] for x in audit['four_controls_comparison']],[10,6.5])
p('Демонстрационный вариант E04=null и C01=planned даёт S02=unknown и задачу проверки E04. Это отдельный опыт с двумя явно требуемыми изменениями. Исходные данные не изменяются; restored_identical='+str(audit['defence_demo']['restored_identical'])+'.')
h('8. План уточнений и защиты')
for q in plan['questions']:
 p(f"{q['condition_id']}, сценарии {', '.join(q['scenarios'])}: отвечает {q['owner']}; срок {q['due_date']}. {q['scope']}. Метод: {q['verification']}. Критерий: {q['criterion']}. Статус: проверка не выполнена.")
p('Остаточный подтверждённый путь S05 требует реализации и проверки C05 — второго согласования изменения закрытой ведомости. Владелец — учебный отдел, срок — 15.12.2026. C04 сохраняет след изменения и помогает расследованию, но предотвращения не обеспечивает.')
p('Для blocked-путей план сохраняет основание и условие повторного контроля. Особое внимание требуется независимому мобильному API: исходное E15=false — условность макета; реальная конфигурация нуждается в подтверждении владельцем.')
h('Источники и применимость',2)
for src in data['sources']:p(f"{src['id']}: {src['title']}. Применимость: {src['applicability']}. Сценарии: {', '.join(src['scenario_ids'])}. Происхождение — лекция; внешнего проверенного идентификатора нет. Дата чтения: {src['checked_at']}.")
p('По каждому источнику с external_id=null создана отдельная задача проверки первоисточника. Сведения из лекции не объявляются самостоятельно проверенной записью БДУ или ATT&CK и не меняют evidence автоматически.')
page();h('9. Воспроизведение и вывод')
p('Из каталога threat_lab выполнить:')
for cmd in ['python -m programs.main --mode all','python -m unittest discover -s tests -v','python -m programs.run_tests']:
 para=p(cmd);para.paragraph_format.left_indent=Cm(0.5)
p('Для проверки отдельной копии предусмотрены --data-dir и --output-dir. Например, после изменения E04.value на null и C01.state на planned выполнить анализ в demo_output, открыть final_report.txt и задачу E04. Затем повторить обычный запуск с исходным data.')
p('Коды завершения: 0 — успешный анализ, включая unknown; 2 — ошибка входа; 3 — ошибка записи. Повреждённый JSON, отсутствие файла, неверные ссылки и неверные типы сопровождаются диагностикой. Неизвестный режим отклоняется argparse с подсказкой.')
p('Аналитические результаты создаются из одного снимка данных и содержат одинаковую версию и SHA-256. Файлы подготавливаются перед заменой; общий маркер успеха записывается последним. Несколько файлов не образуют единую атомарную транзакцию файловой системы: при сбое нужно проверить run_status.json и контрольные суммы, а затем повторить экспорт.')
p('Получена объяснимая цепочка «система → актив → исходный доступ → условия → последствие → мера → проверка». Учебные меры перекрыли три подтверждённых пути. S05 остаётся подтверждённым, S01 и S06 требуют новых свидетельств. Работоспособность копии в пределах допустимого простоя не установлена. Для реального объекта потребуются обследование, актуальные документы и самостоятельная проверка защитных механизмов.')
h('Контрольные суммы исходных наборов',2)
for name,digest in model['input_sha256'].items():
 para=p(name+'\n'+digest)
 for run in para.runs:run.font.size=Pt(10)
doc.core_properties.title='Лабораторная работа 6. Модель угроз и нарушителя'
doc.core_properties.author='Писарев М. И.; Горшков Р. С.'
doc.core_properties.subject='ThreatLab, портал Орбита, версия '+model['version']
doc.save(OUT)
print(OUT)
