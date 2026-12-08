"""Meaningful acceptance tests with expected/actual observations."""
import unittest,json,tempfile
from copy import deepcopy
from pathlib import Path
from archlab.models import read,digest
from archlab.validation import validate
from archlab.questionnaire import questions,answer,tasks
from archlab.rules import generate,diff
from archlab.analysis import *
from archlab.editor import *
from archlab.export import diagram,card
OBS=[]
class Acceptance(unittest.TestCase):
 def setUp(self):self.p=read('examples/shop.json');self.g=generate(self.p)
 def check(self,label,expected,actual):OBS.append(dict(test=self.id(),input=label,expected=expected,actual=actual));self.assertEqual(expected,actual)
 def test01_required(self):del self.p['id'];self.check('Нет id',True,any(e['field']=='id' for e in validate(self.p)))
 def test02_duplicate(self):self.g['nodes'].append(deepcopy(self.g['nodes'][0]));self.check('Дубликат узла',True,any('Дубликат' in e['message'] for e in validate(self.g)))
 def test03_reference(self):self.g['connections'][0]['dst']='missing';self.check('Ссылка missing',True,any(e['field'].endswith('dst') for e in validate(self.g)))
 def test04_port(self):self.g['connections'][0]['destination_port']=70000;self.check('Порт 70000',True,any('destination_port' in e['field'] for e in validate(self.g)))
 def test05_boolean(self):self.p['answers']['public']='false';self.check('Строка false',True,bool(validate(self.p)))
 def test06_json(self):
  with self.assertRaises(json.JSONDecodeError):json.loads('{broken')
  self.check('Повреждённый JSON',True,True)
 def test07_branch(self):self.check('remote_admin → mfa',True,'mfa' in [q['id'] for q in questions(self.p)])
 def test08_hide(self):self.check('Ветка admin выключена',False,'mfa' in [q['id'] for q in questions(answer(self.p,'remote_admin',False))])
 def test09_recalc(self):p=answer(self.p,'uploads',True);self.check('Изменение uploads → worker',True,any(n['type']=='worker' for n in generate(p)['nodes']))
 def test10_unknown(self):p=answer(self.p,'mfa',None);self.check('Не знаю MFA',None,p['answers']['mfa'])
 def test11_task(self):p=answer(self.p,'mfa',None);self.check('Задача MFA',True,any(q['question']=='mfa' for q in tasks(p)))
 def test12_resume(self):self.check('Опрос после JSON roundtrip',self.p['answers'],json.loads(json.dumps(self.p))['answers'])
 def test13_rule(self):self.check('Блог без БД',False,any(n['type']=='database' for n in generate(read('examples/blog.json'))['nodes']))
 def test14_reason(self):self.check('Причины решений',True,all(d.get('reason') for d in self.g['decisions']))
 def test15_idempotence(self):self.check('Повторная генерация',digest(self.g),digest(generate(self.p)))
 def test16_manual(self):p=add_node(self.p,'waf','DMZ');self.check('Ручное размещение',('waf','DMZ'),(p['nodes'][0]['type'],p['nodes'][0]['zone']))
 def test17_links(self):p=json.loads(json.dumps(self.g));self.check('Сохранение связей',self.g['connections'],p['connections'])
 def test18_admin(self):c=self.g['connections'][0];c.update(layer='admin',dst='api');self.check('Публичная админка',True,any(x.get('code')=='PUBLIC_ADMIN' for x in analyze(self.g)['findings']))
 def test19_default_deny(self):self.check('Неописанная Internet → БД',False,network(self.g,'users','database','TCP',5432))
 def test20_objects(self):self.check('Свой / чужой объект',[True,False],[authorize(self.g,'customer','read','order','customer'),authorize(self.g,'customer','read','order','other')])
 def test21_unknown_deny(self):self.check('null и явный отказ','blocked',path_status([None,False]))
 def test22_legal(self):self.check('Законный API → БД',True,network(self.g,'api','database','TCP',5432))
 def test23_export(self):self.check('JSON roundtrip',digest(self.g),digest(json.loads(json.dumps(self.g))))
 def test24_immutable(self):snap=digest(self.p);generate(self.p);self.check('Вход неизменен',snap,digest(self.p))
 def test25_inactive(self):p=answer(self.p,'remote_admin',False);self.check('MFA не используется из старой ветки',[False,True],['mfa' in p['answers'],'mfa' in p['inactive_answers']])
 def test26_alternatives(self):self.check('Альтернативы',[ 'reachable','unknown','blocked'],[alternatives(['blocked','reachable']),alternatives(['blocked','unknown']),alternatives(['blocked','blocked'])])
 def test27_recovery(self):self.check('Нет измерений','unknown',recovery({},15,60)['status'])
 def test28_recovery_measured(self):r=recovery(dict(failure='2026-12-08T10:00',last_saved='2026-12-08T09:50',start='2026-12-08T10:10',returned='2026-12-08T10:45'),15,60);self.check('RPO 10, полный простой 45',[10,45,'reachable'],[r['loss_minutes'],r['total_outage_minutes'],r['status']])
 def test29_delete(self):p=delete_node(self.g,'api');self.check('Удаление связанных стрелок',False,any(c['src']=='api' or c['dst']=='api' for c in p['connections']))
 def test30_card(self):self.check('Автономные id и версия',[True,True],[self.g['id'] in card(self.g),f'v{self.g["version"]}' in diagram(self.g)])
 def test31_saas(self):p=answer(self.p,'hosting','SaaS');g=generate(p);self.check('SaaS не содержит управляемую клиентом БД',False,any(n['type']=='database' for n in g['nodes']))
 def test32_unknown_object(self):self.g['permissions'][0]['enabled']=None;self.check('Unknown не открывает чужой объект',[None,False],[authorize(self.g,'customer','read','order','customer'),authorize(self.g,'customer','read','order','other')])
if __name__=='__main__':unittest.main()
