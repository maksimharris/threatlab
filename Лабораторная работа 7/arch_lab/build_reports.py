"""Reproducible project versions, exports, scenarios, defects and experiments."""
import io,json,unittest
from copy import deepcopy
from archlab.models import ROOT,read,save_json,digest
from archlab.rules import generate,diff
from archlab.analysis import analyze,network,authorize,path_status,recovery
from archlab.questionnaire import answer,tasks
from archlab.validation import validate
from archlab.editor import add_node,delete_node,reject
from archlab.export import card,diagram

def main():
 p=read('examples/shop.json');g=generate(p);g['versions']={'draft':deepcopy(p),'proposed':deepcopy(g)};g['stage']='final';g['versions']['final']={k:v for k,v in g.items() if k!='versions'}
 save_json(ROOT/'saved/ORB-SHOP.json',g)
 for name in ['shop','blog','medical']:
  x=g if name=='shop' else generate(read(f'examples/{name}.json'))
  save_json(ROOT/f'documents/{name}_project.json',x)
  (ROOT/f'documents/{name}_card.html').write_text(card(x),encoding='utf-8')
  (ROOT/f'documents/{name}_diagram.svg').write_text(diagram(x,'network'),encoding='utf-8')
 scenarios=[]
 def scenario(sid,title,expected,actual,action):scenarios.append(dict(id=sid,title=title,input='Орбита; версия '+str(p['version']),actions=action,expected=expected,actual=actual,passed=expected==actual,evidence='Исполняется build_reports.py',rules_version='1.0'))
 incomplete=answer(p,'mfa',None)
 scenario('S01','Частичный проект',True,bool(tasks(incomplete)),'mfa=null → задача уточнения')
 scenario('S02','Удалённое управление',True,any(n['type']=='vpn' for n in g['nodes']),'remote_admin=true → VPN и bastion')
 changed=answer(p,'remote_admin',False)
 scenario('S03','Изменение прежнего ответа',False,'mfa' in changed['answers'],'Отключить ветку admin; старый ответ не используется')
 scenario('S04','Критичный неизвестный факт','требует уточнения',analyze(generate(incomplete))['status'],'MFA=null → нет подтверждённого проекта')
 manual=add_node(p,'api','Internal');manual=add_node(manual,'users','Internet')
 scenario('S05','Ручное размещение',2,len(manual['nodes']),'Добавить два элемента с сохраняемыми координатами; связь проверяется тестом 17')
 scenario('S06','Предложение',True,len(g['decisions'])>=15,'Выполнить правила и объяснить включённые/исключённые средства')
 declined=reject(g,'waf','Пилот без WAF, требуется компенсирующая проверка')
 scenario('S07','Отклонение рекомендации',1,len(declined['rejections']),'Отклонить WAF с причиной')
 scenario('S08','Прямой доступ к БД',False,network(g,'users','database','TCP',5432),'Проверить точное правило; default deny')
 scenario('S09','Свой и чужой объект',[True,False],[authorize(g,'customer','read','order','customer'),authorize(g,'customer','read','order','other')],'Объектная проверка API независимо от разрешённой сети')
 scenario('S10','Экспорт и импорт',digest(g),digest(json.loads(json.dumps(g))),'JSON roundtrip сохраняет связи и версии')
 scenario('S11','Другие кейсы',True,len(generate(read('examples/blog.json'))['nodes'])!=len(generate(read('examples/medical.json'))['nodes']),'Сравнить блог без БД и медицинский портал')
 scenario('S12','Законные операции',True,network(g,'api','database','TCP',5432) and authorize(g,'customer','read','order','customer'),'После сегментации свой объект и сервисное соединение доступны')
 save_json(ROOT/'reports/scenarios.json',scenarios)
 defects=[]
 for name in ['unknown_node','port_70000','string_false']:
  damaged=deepcopy(g)
  if name=='unknown_node':damaged['connections'][0]['dst']='MISSING'
  if name=='port_70000':damaged['connections'][0]['destination_port']=70000
  if name=='string_false':damaged['answers']['public']='false'
  save_json(ROOT/f'reports/defects/{name}.json',damaged)
  defects.append(dict(name=name,before=validate(damaged),after=validate(g),recalculated=analyze(g)['status']))
 save_json(ROOT/'reports/defects.json',defects)
 experiments=[dict(id='E01',change='Публичный proxy захвачен',results={target:network(g,'proxy',target,'TCP',5432 if target=='database' else 443) for target in ['waf','api','database','backup']},explanation='Прямые БД/копии закрыты; разрешённый путь к API через WAF сохраняется. API ограничивает scope=own.'),dict(id='E02',change='WAF отключён, parameterized=true',result='SQL-параметризация сохраняет разделение команды и данных; WAF не является её основанием',parameterized=g['answers']['parameterized']),dict(id='E03',change='SIEM alert=true; reaction=false',alert=True,blocked=False,explanation='Оповещение не изменяет сетевую политику без реакции'),dict(id='E04',change='Из unknown в измеренное восстановление',before=recovery({},15,60),after=recovery(dict(failure='2026-12-08T10:00',last_saved='2026-12-08T09:50',start='2026-12-08T10:10',returned='2026-12-08T10:45'),15,60),business_check='Своя запись читается после возврата сервиса',legal_operation=authorize(g,'customer','read','order','customer'))]
 import sqlite3
 db=sqlite3.connect(':memory:');db.execute('CREATE TABLE orders (owner TEXT, value TEXT)');db.execute('INSERT INTO orders VALUES (?,?)',('customer','order-42'))
 payload="customer' OR '1'='1"
 injection=db.execute('SELECT value FROM orders WHERE owner=?',(payload,)).fetchall()
 legal=db.execute('SELECT value FROM orders WHERE owner=?',('customer',)).fetchall()
 experiments[1]['measured']={'waf':False,'parameterized':True,'injection_rows':len(injection),'legal_rows':len(legal)}
 assert injection==[] and len(legal)==1
 db.commit();restored=sqlite3.connect(':memory:');db.backup(restored)
 experiments[3]['restored_rows']=restored.execute('SELECT value FROM orders WHERE owner=?',('customer',)).fetchall()
 experiments[3]['time_basis']='Синтетические контрольные временные отметки, не замер действующей инфраструктуры'
 save_json(ROOT/'reports/experiments.json',experiments)
 import tests.test_acceptance as t
 stream=io.StringIO();result=unittest.TextTestRunner(stream=stream,verbosity=2).run(unittest.defaultTestLoader.loadTestsFromModule(t))
 (ROOT/'reports/tests.txt').write_text(stream.getvalue()+'\n'+json.dumps(t.OBS,ensure_ascii=False,indent=2),encoding='utf-8')
 save_json(ROOT/'reports/test_summary.json',dict(tests=result.testsRun,failures=len(result.failures),errors=len(result.errors)))
 print(stream.getvalue());assert result.wasSuccessful();assert all(x['passed'] for x in scenarios)
if __name__=='__main__':main()
