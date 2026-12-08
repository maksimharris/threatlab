"""Build the Russian submission from the retained Lab 6 Word design."""
import json,hashlib,re
from copy import deepcopy
from pathlib import Path
from docx import Document
from docx.shared import Cm,Pt
from docx.oxml import OxmlElement
from docx.oxml.ns import qn
from archlab.models import ROOT,read,save_json
from archlab.analysis import analyze
REF=ROOT.parent.parent/'Лабораторная работа 6/Лабораторная работа 6 Писарев Горшков.docx'
reference=Document(REF)
body_pattern=deepcopy(reference.paragraphs[41]._p)
source_urls=[('OWASP Threat Modeling','https://cheatsheetseries.owasp.org/cheatsheets/Threat_Modeling_Cheat_Sheet.html','Модель, активы, границы; ответы 13–16, 25'),('Microsoft Shared Responsibility','https://learn.microsoft.com/en-us/azure/security/fundamentals/shared-responsibility','Ответы 9–12; обязанности клиента и поставщика'),('C4 Diagrams','https://c4model.com/diagrams','Ответы 15,25; раздельные представления'),('OWASP SQL Injection Prevention','https://cheatsheetseries.owasp.org/cheatsheets/SQL_Injection_Prevention_Cheat_Sheet.html','Ответ 20; параметризация и минимум прав'),('Netfilter Using iptables','https://netfilter.org/documentation/HOWTO/packet-filtering-HOWTO-7.html','Ответ 1; правила и запрет по умолчанию; историческое руководство, не инструкция установки'),('AWS WAF and Shield','https://docs.aws.amazon.com/waf/latest/developerguide/what-is-aws-waf.html','Ответы 2,6; видимость и границы средств'),('Suricata overview','https://docs.suricata.io/en/latest/what-is-suricata.html','Ответы 3,4; IDS и inline IPS'),('Microsoft Sentinel overview','https://learn.microsoft.com/en-us/azure/sentinel/overview','Ответ 5; сбор и корреляция'),('OpenVPN How-To','https://openvpn.net/community-docs/how-to/','Ответ 7; аутентификация, маршруты и отзыв'),('Azure Bastion overview','https://learn.microsoft.com/en-us/azure/bastion/bastion-overview','Ответ 8; управляемый административный доступ'),('Kubernetes Security','https://kubernetes.io/docs/concepts/security/','Ответы 19,21; изоляция нагрузки')]
save_json(ROOT/'documents/sources.json',[dict(title=t,url=u,accessed='2026-12-08',application=a) for t,u,a in source_urls])
controls=[('Firewall','IP, транспорт, порт, состояние','Точное разрешение/default deny','Периметр','Не проверяет владельца объекта','Другой источник или порт отклонён'),('WAF','Доступный HTTP после TLS','Правила и сигнатуры, allow/block/count','HTTP-путь до API','Ложные срабатывания; не исправляет SQL','Свой заказ проходит; тестовый шаблон отклонён'),('IDS','Копия пакетов/событий','Сигнатура → alert','Наблюдающая точка','Не блокирует; неполная видимость','Событие поступило аналитику'),('IPS','Трафик на пути','Inline drop/pass','Перед защищаемой целью','Отказ/ошибка влияет на доступность','Ложное срабатывание и fail-mode'),('SIEM','Нормализованные события','Корреляция → alert → отдельная реакция','Контур мониторинга','Без реакции блокировки нет','Проверить время и correlation_id'),('Anti-DDoS','Объём, частота, протокол','Очистка и rate limit','У провайдера до канала','Не увеличивает локальный узкий канал','Нагрузка с законными запросами'),('VPN','Идентичность, ключи, маршруты','Защищённый туннель','Удалённый вход','Не даёт всех прав; захват клиента','Отзыв и запрет лишней подсети'),('Bastion','Админ-роль и сессия','Контролируемый переход к целям','Контур управления','Компрометация и общие учётки','Целевая сессия и событие аудита')]
responsibility=[('Оборудование','Клиент','Провайдер','Провайдер','Провайдер'),('Сеть','Клиент','Провайдер физически; клиент виртуально','Провайдер; клиент доступные правила','Провайдер; клиент настройки арендатора'),('ОС','Клиент','Клиент — гостевая','Провайдер','Провайдер'),('Приложение','Клиент','Клиент','Клиент — код','Провайдер; клиент конфигурация'),('Идентичности','Клиент','Клиент и область провайдера','Клиент и область провайдера','Клиент — аккаунты/роли'),('Данные','Клиент','Клиент','Клиент','Клиент в доступных функциях'),('Журналирование','Клиент','Каждый свой слой; клиент собирает','Провайдер платформы; клиент приложения','Функция поставщика, включение и анализ клиента'),('Восстановление','Клиент','Провайдер слоя; клиент бизнеса','Договор платформы + тест клиента','Договор/экспорт + проверка клиента')]
save_json(ROOT/'documents/responsibility.json',responsibility)
(ROOT.parent/'analysis/artifact.md').write_text('Reference: '+str(REF)+'\nSHA-256: '+hashlib.sha256(REF.read_bytes()).hexdigest()+'\nRetain title paragraphs and student/teacher table; replace only laboratory number 6 → 7. Preserve section geometry, theme, Normal, Heading styles, numbering and header/footer. Body paragraphs clone reference paragraph 41, headings use source styles; source body content after Цель is replaced by Lab 7 content. Tables use repeated header and no row splitting. Final content follows source order: goal, theory, practice, conclusion.\n',encoding='utf-8')

def base():
 d=Document(REF);cut=False
 for el in list(d.element.body):
  if el.tag==qn('w:p') and ''.join(el.xpath('.//w:t/text()')).strip()=='Цель':cut=True
  if cut and el.tag!=qn('w:sectPr'):d.element.body.remove(el)
 # Keep the title design, but do not transfer a prior handwritten signature.
 for graphic in d.element.body.xpath('.//w:drawing | .//w:pict'):
  graphic.getparent().remove(graphic)
 blanks=[x for x in d.paragraphs if not x.text.strip() and x._p.xpath('.//w:br[@w:type="page"]')]
 for extra in blanks[1:]:extra._p.getparent().remove(extra._p)
 for p in d.paragraphs:
  if 'ЛАБОРАТОРНОЙ РАБОТЫ' in p.text:
   for r in p.runs:r.text=r.text.replace('6','7')
 return d

def para(d,text):
 el=deepcopy(body_pattern)
 for child in list(el):
  if child.tag!=qn('w:pPr'):el.remove(child)
 r=OxmlElement('w:r');rp=deepcopy(reference.paragraphs[41].runs[0]._r.rPr)
 if rp is not None:r.append(rp)
 t=OxmlElement('w:t');t.text=text;r.append(t);el.append(r);d.element.body.insert(len(d.element.body)-1,el)
 return el

def heading(d,text,level=1):d.add_heading(text,level)
def table(d,headers,rows):
 t=d.add_table(rows=1,cols=len(headers));t.style='Table Grid'
 for i,h in enumerate(headers):t.rows[0].cells[i].text=h
 for row in rows:
  for i,v in enumerate(row):t.add_row() if False else None
  cells=t.add_row().cells
  for i,v in enumerate(row):cells[i].text=str(v)
 for ri,row in enumerate(t.rows):
  pr=row._tr.get_or_add_trPr();pr.append(OxmlElement('w:cantSplit'))
  if ri==0:pr.append(OxmlElement('w:tblHeader'))
  for c in row.cells:
   for p in c.paragraphs:
    for r in p.runs:r.font.size=Pt(10);r.bold=ri==0
 return t

def theory(d):
 heading(d,'Теоретическая подготовка')
 for b in (ROOT/'documents/theory_answers.txt').read_text(encoding='utf-8-sig').split('\n\n'):
  lines=b.strip().splitlines()
  if not lines:continue
  heading(d,lines[0],2)
  for line in lines[1:]:para(d,line)
 heading(d,'Сопоставление восьми средств защиты',2)
 table(d,['Средство','Данные','Механизм','Место','Ограничение','Проверка'],controls)
 heading(d,'Матрица ответственности',2)
 table(d,['Слой','Собственная','IaaS','PaaS','SaaS'],responsibility)
 for title,text in [('Собственная инфраструктура','Риски: питание, обновления, общая роль копий. Меры: автономное питание, управление обновлениями, независимое резервирование. Остаток: человеческая ошибка и общий физический отказ.'),('IaaS','Риски: открытый SSH, широкая IAM-роль, удаление дисков. Меры: закрытый административный путь, минимальные роли, независимая копия. Остаток: зависимость от провайдера и уязвимость кода.'),('PaaS','Риски: публичная БД, секрет в коде, ограниченные события. Меры: private endpoint, identity хранилища секретов, сбор доступных журналов. Остаток: платформенные ограничения и переносимость.'),('SaaS','Риски: публичные ссылки, захват администратора, задержка экспорта. Меры: роли/MFA, запрет внешних ссылок, проверка выгрузки. Остаток: функции и доступность поставщика.')]:para(d,title+'. '+text)

def main():
 d=base();heading(d,'Цель');para(d,'Подробно изучить работу средств защиты и риски моделей размещения; разработать интерактивный ArchLab для уточняющего опроса, ручного конструирования, объяснимой генерации, проверки и экспорта безопасной архитектуры.')
 theory(d)
 td=base();heading(td,'Теоретические ответы к лабораторной работе № 7');theory(td);td.save(ROOT/'documents/theory_answers.docx')
 heading(d,'Практическая часть')
 sections=[('Назначение сервиса и исходные кейсы','ArchLab — локальный HTTP-сервис на Python 3.11+ со стандартной библиотекой и браузерным интерфейсом HTML/CSS/JavaScript. Приложение не требует БД, внешнего API или установки библиотек. Основной кейс — магазин «Орбита» ORB-SHOP. Дополнительные примеры — блог на PaaS и медицинский портал. Всего представлены шесть карточек мастерской. Идентификатор A02 сохраняет преемственность с ЛР6, но магазин не переименовывает университетский портал ORB-PORTAL.'),('Архитектура собственного сервиса','models отвечает за канонический JSON, хранение и хеширование; questionnaire — применимость вопросов и неактивные ответы; validation — структуры, ссылки и типы; rules — предложение и сравнение; editor — ручные изменения; analysis — соединения, объектные права, замечания и восстановление; export — SVG и автономную карточку; server — HTTP и сохранение проектов. Интерфейс не хранит отдельную скрытую модель безопасности: все разделы используют один проект.'),('Модель данных','Проект содержит id, версию, назначение, владельца, ограничения, ответы, активы, узлы, соединения, идентичности, права, решения, историю, версии и ручные отклонения. Актив описывает владельца, ценность, категорию, свойства C/I/A, хранение, читателей, срок и последствие. Подключение содержит инициатора, src/dst, транспорт, порт, данные, назначение, TLS и точку завершения. Координаты относятся только к отображению.'),('Адаптивный опрос','Подготовлено 36 вопросов с условными ветками публичного HTTP, удалённого управления, облака, SaaS, подрядчика, файлов, чувствительных данных, интеграции, журналов и копий. При отключении remote_admin ответ MFA переносится в inactive_answers и не участвует в генерации. Null сохраняет «не знаю», критичные вопросы создают задачу с владельцем и блокируемым решением. Старый результат получает stale=true.'),('Ручной конструктор','Палитра содержит 17 типов. Узлы добавляются в пять областей, свойства и координаты меняются в JSON-панели. Удаление узла удаляет его связи. Направленная связь задаётся через источник, получателя и порт; отдельная панель позволяет изменить все её поля. Права на операции и объекты редактируются отдельно. Сетевой, смысловой, административный, журнальный и резервный слои переключаются, контекст отличается от развёртывания.'),('Генератор и версии','В data/rules.json находятся 17 явных правил с условием, элементом, причиной, ограничением, проверкой и источником. Генератор не добавляет БД статическому блогу, обработчик — проекту без файлов, VPN — проекту без удалённого управления. SaaS обозначает границу поставщика. Draft и proposed сравниваются по узлам, размещению, соединениям и правам. Предложение принимается целиком или по элементу; ручной отказ требует причины. Сохранение фиксирует самостоятельную версию текущей стадии.'),('Проверки архитектуры','Общие проверки находят публичную БД и прямой административный путь, избыточный межзонный доступ, отсутствующее основание правила, незащищённый чувствительный участок, невидящий HTTP WAF, чрезмерную роль БД, отсутствие объектной авторизации, совмещённое удаление данных и копий и отсутствие административного журнала. Дополнительно проверяются MFA, параметризация, восстановление и отсутствующий принятый контроль. Это учебные правила, а не работающий firewall или сертификация.'),('Анализ пути и законные операции','Сетевой доступ определяется точным tuple src/dst/transport/destination_port; неописанное соединение запрещено. Право read/order/customer со scope=own проверяется независимо. Обязательные проверки соединяются так: любой отказ → blocked; при отсутствии отказов и наличии null → unknown; все пройдены → reachable. Альтернатива reachable достаточна, иначе сохраняется unknown до закрытия всех путей. Законная операция своего заказа остаётся доступной.'),('Карточка, экспорт и ответственность','JSON сохраняет все связи, координаты и версии. SVG содержит id и версию проекта, легенду, области и подписи каналов. Автономный HTML включает паспорт, активы, ответы, выбранные и исключённые средства, соединения, права, решения, замечания и задачи. В карточку включены матрица ответственности и объяснение ограничений IaaS/PaaS/SaaS. Дата, версия правил и SHA-256 исходных ответов видны при экспорте. После изменения ответа требуется повторный расчёт.')]
 for title,text in sections:heading(d,title);para(d,text)
 heading(d,'Шесть исходных кейсов',2)
 for c in read('cases.json'):para(d,c['name']+'. Назначение: '+c['purpose']+'. Пользователи: '+c['users']+'. Активы: '+c['assets']+'. Вход: '+c['public_entry']+'. Управление: '+c['admin_path']+'. Зависимости: '+c['dependencies']+'. Недопустимо: '+c['consequence']+'.')
 heading(d,'Активы основного проекта',2)
 table(d,['ID, актив','Категория, хранение','Владелец, читатели и срок'],[[a['id']+' '+a['name'],a['category']+'; '+a['storage'],a['owner']+'; '+a['readers']+'; '+a['retention']] for a in read('examples/shop.json')['assets']])
 heading(d,'Реестр решений основного проекта')
 g=json.loads((ROOT/'documents/shop_project.json').read_text(encoding='utf-8'))
 for x in g['decisions']:para(d,f"{x['rule_id']}. {x.get('requirement','')}: {'включено' if x['included'] else 'исключено'}. Ответ {x.get('answer')}: {x.get('value')}. {x['reason']}. Проверка: {x.get('verification','Повторный анализ')}.")
 heading(d,'Сквозные сценарии и тестирование')
 summary=json.loads((ROOT/'reports/test_summary.json').read_text(encoding='utf-8'));para(d,f"Выполнены {summary['tests']} автоматических теста unittest: ошибок {summary['errors']}, провалов {summary['failures']}. Протокол с входами, ожидаемыми и фактическими результатами — reports/tests.txt. Сквозные сценарии S01–S12 выполняются в build_reports.py; фактические результаты приведены ниже.")
 for x in json.loads((ROOT/'reports/scenarios.json').read_text(encoding='utf-8')):para(d,f"{x['id']}. {x['title']}. Действия: {x['actions']}. Ожидается: {x['expected']}. Фактически: {x['actual']}. Совпадение: {x['passed']}.")
 para(d,'Дополнительно пройдены 12 HTTP-проверок локального сервиса; результаты сохранены в reports/http_checks.json. Браузерная проверка подтвердила добавление узла, генерацию и принятие предложения, переключение слоя, пересчёт и исчезновение вопроса MFA при отключении удалённого управления.')
 heading(d,'Контрольные дефекты')
 for x in json.loads((ROOT/'reports/defects.json').read_text(encoding='utf-8')):
  para(d,f"{x['name']}: до исправления {x['before']}; после исправления {x['after']}; повторный расчёт: {x['recalculated']}.")
 heading(d,'Четыре опыта')
 for x in json.loads((ROOT/'reports/experiments.json').read_text(encoding='utf-8')):para(d,json.dumps(x,ensure_ascii=False))
 heading(d,'Инструкция воспроизведения')
 for s in ['Открыть PowerShell в arch_lab. Установка зависимостей для сервиса не требуется.','python -m archlab.server','Открыть http://127.0.0.1:8767. Пройти опрос, собрать draft, сохранить, создать proposed, принять предложение, пересчитать и экспортировать.','python -m unittest discover -s tests -v','python build_reports.py','Наборы входов находятся в data/examples, пользовательские сохранения — в saved. Ошибочный импорт не заменяет открытый проект.'] :para(d,s)
 heading(d,'Ограничения и участие в защите')
 para(d,'Базовый пример сохраняет unknown по фактическому восстановлению: фиктивная уверенность не подставляется. Проверяется модель, а не реальная инфраструктура. Не реализованы развёртывание оборудования, реальная инспекция пакетов, полнота всех угроз и промышленная многопользовательская работа. Ассистент не выполнял испытаний реальной платёжной или медицинской системы.')
 para(d,'Предлагаемое распределение демонстрации для согласования участниками: Писарев М. И. — модель, опрос, генератор и исполняемые правила; Горшков Р. С. — конструктор, экспорт, сценарии и оформление. Это план защиты, а не утверждение о фактически выполненном каждым участником вкладе.')
 heading(d,'Вывод')
 para(d,'Создан интерактивный ресурс, который связывает требования, уточнения, ручную схему, автоматические решения, проверки и экспорт. Основной проект требует уточнения восстановления; блог не получает ненужную БД и VPN, а медицинский портал сохраняет усиленные требования к данным. Неописанные сетевые соединения отклоняются, объектная авторизация сохраняет законную работу со своей записью. Эксперименты разделяют предотвращение, обнаружение, ограничение и восстановление. Все изменения доступны через интерфейс без правки исходного кода.')
 heading(d,'Источники')
 para(d,'Предоставленная локальная HTML-лекция «Безопасная архитектура», разделы 01–12, блок восстановления и мастерская. Методическое руководство лабораторной № 7. Отчёт № 6 — источник оформления и преемственности понятий.')
 for s in json.loads((ROOT/'documents/sources.json').read_text(encoding='utf-8')):
  el=para(d,s['title']+'. '+s['url']+'. Дата обращения: '+s['accessed']+'.')
  pr=el.get_or_add_pPr();spacing=OxmlElement('w:spacing');spacing.set(qn('w:after'),'0');spacing.set(qn('w:line'),'220');spacing.set(qn('w:lineRule'),'auto');pr.append(spacing)
  for run in el.xpath('./w:r'):
   rp=run.get_or_add_rPr();size=OxmlElement('w:sz');size.set(qn('w:val'),'20');rp.append(size)
 d.save(ROOT.parent/'Лабораторная работа 7 Писарев Горшков.docx')
 print('Word reports created')
if __name__=='__main__':main()
