"""Structural errors are distinct from architectural findings and unknown facts."""
from .models import read,ZONES

def validate(p):
 errors=[]
 def e(field,message):errors.append(dict(field=field,message=message,kind='input_error'))
 if not isinstance(p,dict):return [dict(field='root',message='Нужен JSON-объект',kind='input_error')]
 for k,t in {'id':str,'name':str,'version':int,'owner':str,'purpose':str,'answers':dict,'assets':list,'nodes':list,'connections':list,'permissions':list,'identities':list}.items():
  if k not in p or type(p[k]) is not t:e(k,'Отсутствующее поле или неверный тип')
 if errors:return errors
 for q in read('questions.json'):
  v=p['answers'].get(q['id'])
  if v is not None and (q['type']=='bool' and type(v) is not bool or q['type']=='number' and (type(v) not in [int,float] or v<0) or q['type']=='text' and not isinstance(v,str)):e('answers.'+q['id'],'Неверный тип ответа; unknown хранится null')
 if p['answers'].get('hosting') not in [None,'IaaS','PaaS','SaaS','On-prem']:e('answers.hosting','Недопустимая модель размещения')
 ids=set();types={x['id'] for x in read('catalog.json')}
 for i,n in enumerate(p['nodes']):
  if not isinstance(n,dict):e(f'nodes.{i}','Нужен объект');continue
  for k in ['id','type','name','zone','x','y']:
   if k not in n:e(f'nodes.{i}.{k}','Обязательное поле')
  if not isinstance(n.get('id'),str):e(f'nodes.{i}.id','Нужна строка');continue
  if n['id'] in ids:e('nodes.'+n['id']+'.id','Дубликат id')
  ids.add(n['id'])
  if not isinstance(n.get('type'),str) or n['type'] not in types:e('nodes.'+n['id']+'.type','Неизвестный тип')
  if n.get('zone') not in ZONES:e('nodes.'+n['id']+'.zone','Неизвестная область')
  for k in ['x','y']:
   if type(n.get(k)) not in [int,float]:e('nodes.'+n['id']+'.'+k,'Нужна числовая координата')
 edgeids=set()
 for i,c in enumerate(p['connections']):
  if not isinstance(c,dict):e(f'connections.{i}','Нужен объект');continue
  for k in ['id','src','dst','initiator','transport','destination_port','purpose','data','tls','tls_end','layer','rule']:
   if k not in c:e(f'connections.{i}.{k}','Обязательное поле')
  if isinstance(c.get('id'),str):
   if c['id'] in edgeids:e(f'connections.{i}.id','Дубликат id')
   edgeids.add(c['id'])
  for k in ['src','dst','initiator']:
   if not isinstance(c.get(k),str) or c[k] not in ids:e(f'connections.{i}.{k}','Неизвестная ссылка')
  if type(c.get('destination_port')) is not int or not 1<=c['destination_port']<=65535:e(f'connections.{i}.destination_port','Порт должен быть целым 1–65535')
  if c.get('transport') not in ['TCP','UDP']:e(f'connections.{i}.transport','Допустим TCP/UDP')
  if type(c.get('tls')) not in [bool,type(None)]:e(f'connections.{i}.tls','Только bool/null')
 for i,a in enumerate(p['assets']):
  if not isinstance(a,dict):e(f'assets.{i}','Нужен объект');continue
  for k in ['id','name','owner','value','category','properties','storage','readers','retention','consequence']:
   if k not in a:e(f'assets.{i}.{k}','Обязательное поле')
 for collection in ['assets','permissions','identities']:
  seen=set()
  for i,obj in enumerate(p[collection]):
   if not isinstance(obj,dict):e(f'{collection}.{i}','Нужен объект');continue
   ident=obj.get('id')
   if not isinstance(ident,str) or not ident:e(f'{collection}.{i}.id','Нужен непустой id')
   elif ident in seen:e(f'{collection}.{i}.id','Дубликат id')
   else:seen.add(ident)
 for i,right in enumerate(p['permissions']):
  if not isinstance(right,dict):e(f'permissions.{i}','Нужен объект');continue
  for k in ['id','subject','operation','object','scope','enabled']:
   if k not in right:e(f'permissions.{i}.{k}','Обязательное поле')
  if right.get('scope') not in ['own','all']:e(f'permissions.{i}.scope','Допустим own/all')
  if type(right.get('enabled')) not in [bool,type(None)]:e(f'permissions.{i}.enabled','Только bool/null')
 return errors
