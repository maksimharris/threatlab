"""Network reachability, object authorization and recovery are separate decisions."""
from datetime import datetime
from .validation import validate
from .models import read
from .questionnaire import tasks

def path_status(checks):return 'blocked' if False in checks else 'unknown' if None in checks else 'reachable'
def alternatives(paths):return 'reachable' if 'reachable' in paths else 'unknown' if 'unknown' in paths else 'blocked'
def network(p,src,dst,transport,port):return any(c['src']==src and c['dst']==dst and c['transport']==transport and c['destination_port']==port for c in p['connections'] if c['layer']!='logs')
def authorize(p,subject,operation,obj,owner):
 rights=[r for r in p['permissions'] if r['subject']==subject and r['operation']==operation and r['object']==obj]
 if not rights:return False
 status=alternatives([path_status([r.get('enabled'), True if r['scope']=='all' else owner==subject]) for r in rights])
 return {'reachable':True,'blocked':False,'unknown':None}[status]

def recovery(times,rpo,rto):
 if any(times.get(k) is None for k in ['failure','last_saved','start','returned']):return dict(status='unknown',reason='Не хватает временных измерений')
 t={k:datetime.fromisoformat(v) for k,v in times.items()}
 if not t['last_saved']<=t['failure']<=t['start']<=t['returned']:return dict(status='blocked',reason='Противоречивый порядок времени')
 loss=(t['failure']-t['last_saved']).total_seconds()/60;outage=(t['returned']-t['failure']).total_seconds()/60
 return dict(status=path_status([loss<=rpo,outage<=rto]),loss_minutes=loss,total_outage_minutes=outage,restore_minutes=(t['returned']-t['start']).total_seconds()/60)

def analyze(p):
 errors=validate(p)
 if errors:return dict(status='есть нарушения',findings=errors,tasks=tasks(p) if isinstance(p.get('answers'),dict) else [])
 findings=[];a=p['answers'];nodes={n['id']:n for n in p['nodes']}
 def finding(code,where,why,fix):findings.append(dict(code=code,field=where,kind='architecture',message=why,consequence='Нарушение границы или избыточные полномочия',fix=fix))
 for n in p['nodes']:
  if n['type']=='database' and n['zone'] in ['Internet','DMZ']:finding('PUBLIC_DB',n['id'],'БД размещена в публичной области','Перенести в Internal и ограничить сетевые источники')
  if n['type']=='waf' and a.get('tls') is True and not a.get('tls_end'):finding('WAF_BLIND',n['id'],'Не определена видимость HTTP после TLS','Указать завершение TLS и участок инспекции')
 for c in p['connections']:
  src=nodes[c['src']];dst=nodes[c['dst']]
  if src['zone']=='Internet' and dst['type']=='database':finding('DIRECT_DB',c['id'],'Прямой публичный доступ к БД','Удалить связь; доступ через API')
  if src['zone']=='Internet' and c['layer']=='admin' and dst['type']!='vpn':finding('PUBLIC_ADMIN',c['id'],'Прямое внешнее администрирование','VPN, MFA, bastion, отдельные роли')
  if not c.get('rule'):finding('NO_BASIS',c['id'],'Нет основания разрешения','Указать правило и владельца')
  if a.get('sensitive') is True and c['tls'] is False: finding('CLEAR_DATA',c['id'],'Незащищённый участок чувствительного потока','Настроить защищённый канал')
  if src['zone']=='DMZ' and dst['type'] in ['database','backup']:finding('EXCESS_ZONE',c['id'],'Прямой доступ DMZ к данным/копиям','Отдельная роль API и контур копирования')
  if c['layer']=='admin' and c.get('logged') is not True:finding('ADMIN_LOG',c['id'],'Административная операция без журнала','Подключить аудит и проверку доставки')
 for i in p['identities']:
  if 'all' in i.get('db_privileges',[]):finding('EXCESS_ROLE',i['id'],'Роль БД имеет все права','Ограничить таблицы и операции')
  if i.get('can_delete_backup') and i.get('db_privileges'):finding('DELETE_BOTH',i['id'],'Одна обычная роль удаляет данные и копии','Разделить управление и удаление')
 if a.get('database') is True and a.get('own_auth') is False: finding('OBJECT_AUTH','answers.own_auth','Нет объектной авторизации','Проверять scope=own независимо от сети')
 if a.get('remote_admin') is True and a.get('mfa') is False:finding('NO_MFA','answers.mfa','Удалённый вход без второго фактора','Включить MFA и проверить аварийный доступ')
 if a.get('database') is True and a.get('parameterized') is False:finding('SQL','answers.parameterized','SQL собирается без параметризации','Отделить команды от данных')
 if a.get('backup') is True and a.get('restored') is False:finding('RESTORE','answers.restored','Проверка восстановления неуспешна','Исправить восстановление и повторить бизнес-операцию')
 if a.get('direct_staff_db') is True:finding('CONFLICT','answers.direct_staff_db','Прямой доступ всех сотрудников противоречит минимуму привилегий','Выбрать ограниченный API или обосновать отдельную роль')
 for decision in p.get('decisions',[]):
  rule=next((r for r in read('rules.json') if r['id']==decision.get('rule_id')),None)
  if decision.get('included') and rule and not any(n['type']==rule['type'] for n in p['nodes']):finding('MISSING_CONTROL',rule['id'],'Принятая рекомендация отсутствует в модели','Вернуть контроль или документировать компенсирующую меру')
 unknown=tasks(p)
 if a.get('sensitive') is True:
  unknown += [dict(question='connection.'+c['id']+'.tls',what='Уточнить защиту чувствительного участка',owner=p['owner'],why='TLS неизвестен',blocked_decisions=[c['id']],criterion='Протокол настройки и проверки канала') for c in p['connections'] if c['tls'] is None]
 return dict(status='черновик' if p.get('stale') or not p['nodes'] else 'есть нарушения' if findings else 'требует уточнения' if unknown else 'проверен по реализованным правилам',findings=findings,tasks=unknown,limitations=['Проверяется учебная модель, не работающая инфраструктура','Захваченный веб-вход сохраняет разрешённый доступ к API; чужой объект должен отклонять API','Подпись, WAF и SIEM не гарантируют предотвращение всех атак'])
