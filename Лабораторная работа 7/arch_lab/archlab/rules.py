"""Rule-based deterministic proposals with explicit applicability and provenance."""
from copy import deepcopy
from .models import read,ZONES,digest
from .questionnaire import questions

def condition(key,a):
 return key=='always' or key=='dynamic' and a.get('public') is True and (a.get('database') is True or a.get('uploads') is True) or a.get(key) is True

def generate(project):
 p=deepcopy(project);p['nodes']=[];p['connections']=[];p['permissions']=[];p['decisions']=[]
 a=p['answers'];saas=a.get('hosting')=='SaaS'
 for rule in read('rules.json'):
  active=condition(rule['condition'],a)
  if saas and rule['type'] not in ['users','api','backup','idp','siem']:active=False
  p['decisions'].append(dict(rule_id=rule['id'],answer=rule['condition'],value=a.get(rule['condition'],'безусловное'),included=active,requirement=rule['requirement'],reason=rule['explanation'] if active else ('Неизвестны необходимые условия; требуется уточнение' if a.get(rule['condition']) is None and rule['condition'] not in ['always','dynamic'] else 'Не применимо к текущей ветке; при SaaS внутренности поставщика не управляются клиентом'),limitation=rule['limitation'],verification=rule['verification'],owner=p['owner'],source=rule['source']))
  if active:
   zone=rule['zone'];index=sum(n['zone']==zone for n in p['nodes'])
   p['nodes'].append(dict(id=rule['type'],type=rule['type'],name=rule['requirement']+(' (граница SaaS)' if saas and rule['type']=='api' else ''),zone=zone,x=ZONES.index(zone)*280+20,y=130+index*100,managed_by='provider' if saas and rule['type']=='api' else 'customer',rule=rule['id']))
 ids={n['id'] for n in p['nodes']}
 def edge(src,dst,port,purpose,layer='network',data='Запрос',tls=True):
  if src not in ids or dst not in ids:return
  p['connections'].append(dict(id=f'{src}-{dst}-{layer}',src=src,dst=dst,initiator=src,transport='TCP',destination_port=port,purpose=purpose,data=data,tls=tls,tls_end=dst if tls else None,layer=layer,rule='Точное разрешение '+src+' → '+dst,identity=src,authorization='scope=own' if dst=='api' else 'service role',logged=a.get('logging'),compromise='Захват источника сохраняет только разрешённую связь'))
 if a.get('public'):
  chain=['users']+[k for k in ['antiddos','router','firewall','proxy','waf','api'] if k in ids]
  for src,dst in zip(chain,chain[1:]):edge(src,dst,443,'Пользовательский HTTPS-запрос',data=a.get('data','Не уточнено'),tls=a.get('tls'))
 elif 'users' in ids:edge('users','api',443,'Внутренний клиент')
 edge('api','database',5432,'Операции с заказами',data=a.get('data','Данные'))
 edge('users','vpn',443,'Аутентификация удалённого администратора','admin')
 edge('vpn','bastion',22,'Ограниченный путь управления','admin')
 edge('bastion','api',22,'Обслуживание приложения','admin')
 edge('bastion','database',22,'Обслуживание БД','admin')
 edge('api','worker',443,'Карантин и обработка','data',data='Файлы')
 edge('api','secrets',443,'Получение секрета','data',data='Ключ интеграции')
 edge('api','backup',443,'Запись независимой копии','backup',data='Снимок')
 edge('api','siem',6514,'События операций','logs',data='Обезличенные события')
 edge('bastion','siem',6514,'Аудит администрирования','logs',data='События сессии')
 edge('firewall','ids',6514,'Копия событий: наблюдение, не inline','logs',data='Метаданные')
 edge('ids','siem',6514,'Оповещения сенсора','logs',data='Alert')
 if 'api' in ids:p['permissions']=[dict(id='own-order',subject='customer',operation='read',object='order',scope='own',enabled=a.get('own_auth'))]
 if a.get('database') and a.get('own_auth') is False:p['decisions'].append(dict(rule_id='AUTH',included=True,reason='Требуется исправление объектной авторизации; сетевой фильтр не заменяет проверку владельца'))
 p['stage']='proposed';p['stale']=False;p['rules_version']='1.0';p['input_sha256']=digest(project['answers']);return p

def diff(before,after):
 old={n['id']:n for n in before['nodes']};new={n['id']:n for n in after['nodes']}
 return dict(added=sorted(new.keys()-old.keys()),removed=sorted(old.keys()-new.keys()),changed=[k for k in new.keys()&old.keys() if new[k]!=old[k]],connections_before=len(before['connections']),connections_after=len(after['connections']),permissions_changed=before['permissions']!=after['permissions'])
