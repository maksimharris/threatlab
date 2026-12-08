"""Adaptive branches, explicit unknowns and inactive historical answers."""
from copy import deepcopy
from .models import read

def applicable(q,a):
 w=q['when']
 return w is None or (w=='cloud' and a.get('hosting') in ['IaaS','PaaS','SaaS']) or (w=='saas' and a.get('hosting')=='SaaS') or a.get(w) is True

def questions(project):return [q for q in read('questions.json') if applicable(q,project['answers'])]
def answer(project,key,value):
 p=deepcopy(project);old=p['answers'].get(key);p['answers'][key]=value
 if key=='purpose':p['purpose']=value or 'Требует уточнения'
 for q in read('questions.json'):
  if not applicable(q,p['answers']) and q['id'] in p['answers']:
   p['inactive_answers'][q['id']]=p['answers'].pop(q['id'])
 p['history'].append(dict(field=key,old=old,new=value,reason='Пересчёт веток; неприменимые ответы исключены из решений'))
 p['version']+=1;p['stale']=True
 return p

def tasks(project):return [dict(question=q['id'],what=q['label'],owner=project['owner'],why='Критичное решение нельзя подтвердить без факта',blocked_decisions=q['affects'],criterion='Подтверждённое значение и протокол проверки') for q in questions(project) if q['critical'] and project['answers'].get(q['id']) in [None,'']]
