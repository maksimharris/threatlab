"""HTTP integration checks; run while the local server is listening."""
import json,urllib.request,urllib.error
from archlab.models import ROOT,read,save_json
results=[]
def request(op,p,**fields):
 req=urllib.request.Request('http://127.0.0.1:8767/api/action',data=json.dumps(dict(op=op,project=p,**fields)).encode(),headers={'Content-Type':'application/json'})
 try:
  with urllib.request.urlopen(req) as response:return response.status,json.load(response)
 except urllib.error.HTTPError as error:return error.code,json.load(error)
def check(name,expected,actual):
 results.append(dict(case=name,expected=expected,actual=actual,passed=expected==actual));assert expected==actual,(name,actual)
p=read('examples/shop.json');code,d=request('add',p,type='database',zone='Internet');p=d['project'];check('Ручное размещение',200,code)
check('Замечание публичной БД',True,'PUBLIC_DB' in [x.get('code') for x in d['analysis']['findings']])
code,d=request('generate',p);proposed=d['proposed'];check('Отдельное предложение',True,len(proposed['nodes'])>len(p['nodes']))
code,d=request('acceptone',p,proposed=proposed,id='api');check('Принятие одного элемента',True,any(n['id']=='api' for n in d['project']['nodes']))
code,d=request('accept',p,proposed=proposed);p=d['project'];check('Версии draft/proposed',True,all(k in p['versions'] for k in ['draft','proposed']))
code,d=request('probe',p,src='users',dst='database',port=5432,owner='other');check('Нет сетевого и чужого объектного права',dict(network_allowed=False,own_object=False),d['probe'])
code,d=request('answer',p,key='remote_admin',value=False);p=d['project'];check('Неактивная ветка MFA',True,'mfa' not in p['answers'] and 'mfa' in p['inactive_answers'])
code,d=request('delete',p,id='api');check('Удаление зависимых связей',False,any(c['src']=='api' or c['dst']=='api' for c in d['project']['connections']))
p['id']='HTTP-DEMO';code,d=request('save',p);check('Сохранение на сервере',200,code)
with urllib.request.urlopen('http://127.0.0.1:8767/api/open?id=HTTP-DEMO&saved=1') as response:opened=json.load(response)
check('Повторное открытие',p['answers'],opened['answers'])
code,d=request('export',p);check('Автономные HTML/SVG/JSON',True,all(k in d for k in ['json','svg','html']) and 'https://cdn' not in d['html'])
wrong=json.loads(json.dumps(p));wrong['answers']['public']='false';code,d=request('check',wrong);check('Ошибочный импорт не сохранён',400,code)
save_json(ROOT/'reports/http_checks.json',results)
print('HTTP integration checks:',len(results),'passed')
