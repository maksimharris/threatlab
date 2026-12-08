"""Editable nodes and connections; semantics do not depend on coordinates."""
from copy import deepcopy
from .models import read,ZONES

def add_node(p,kind,zone,name=None):
 p=deepcopy(p);catalog={c['id']:c for c in read('catalog.json')}
 if kind not in catalog or zone not in ZONES:raise ValueError('Неизвестный тип или область')
 i=1
 while any(n['id']==f'{kind}-{i}' for n in p['nodes']):i+=1
 p['nodes'].append(dict(id=f'{kind}-{i}',type=kind,name=name or catalog[kind]['name'],zone=zone,x=ZONES.index(zone)*280+20,y=130+80*sum(n['zone']==zone for n in p['nodes']),managed_by='customer',rule='Ручное решение'))
 return touched(p)
def touched(p):p['version']+=1;p['stale']=True;return p
def delete_node(p,ident):
 p=deepcopy(p);p['nodes']=[n for n in p['nodes'] if n['id']!=ident];p['connections']=[c for c in p['connections'] if c['src']!=ident and c['dst']!=ident];return touched(p)
def reject(p,ident,reason):
 if not reason.strip():raise ValueError('Нужна причина отказа')
 p=delete_node(p,ident);p['rejections'].append(dict(node=ident,reason=reason,residual='Функция исключённого контроля не подтверждена; требуется повторная проверка'));return p
