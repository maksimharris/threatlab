"""Loopback-only HTTP service with durable JSON projects and no external assets."""
import json,uuid
from copy import deepcopy
from http.server import BaseHTTPRequestHandler,ThreadingHTTPServer
from pathlib import Path
from urllib.parse import urlparse,parse_qs
from .models import ROOT,read,save_json,safe_id
from .validation import validate
from .questionnaire import questions,answer
from .rules import generate,diff
from .analysis import analyze,network,authorize,path_status
from .editor import add_node,delete_node,reject,touched
from .export import diagram,card
class Handler(BaseHTTPRequestHandler):
 def send(self,value,kind='application/json',code=200):
  raw=(json.dumps(value,ensure_ascii=False) if kind=='application/json' else value).encode('utf-8');self.send_response(code);self.send_header('Content-Type',kind+'; charset=utf-8');self.send_header('Content-Length',str(len(raw)));self.end_headers();self.wfile.write(raw)
 def do_GET(self):
  route=urlparse(self.path);q=parse_qs(route.query)
  if route.path=='/':return self.send((ROOT/'web/index.html').read_text(encoding='utf-8-sig'),'text/html')
  if route.path=='/api/init':return self.send(dict(catalog=read('catalog.json'),questions=read('questions.json'),cases=read('cases.json'),examples=[p.stem for p in (ROOT/'data/examples').glob('*.json')],saved=[p.stem for p in (ROOT/'saved').glob('*.json')]))
  if route.path=='/api/open':
   try:
    ident=safe_id(q.get('id',['shop'])[0]);folder='saved' if q.get('saved')==['1'] else 'data/examples';return self.send(json.loads((ROOT/folder/(ident+'.json')).read_text(encoding='utf-8-sig')))
   except (ValueError,OSError) as error:return self.send(dict(error=str(error)),code=400)
  return self.send(dict(error='Not found'),code=404)
 def do_POST(self):
  try:
   if self.headers.get('Origin') not in [None,'http://127.0.0.1:8767','http://localhost:8767']:raise ValueError('Недопустимый Origin')
   size=int(self.headers.get('Content-Length','0'))
   if size>2_000_000:raise ValueError('Слишком большой проект')
   req=json.loads(self.rfile.read(size));p=req['project'];op=req.get('op','check')
   errors=validate(p)
   if errors:return self.send(dict(errors=errors),code=400)
   extra={}
   if op=='answer':p=answer(p,req['key'],req.get('value'))
   elif op=='generate':
    proposed=generate(p);extra={'proposed':proposed,'diff':diff(p,proposed)}
   elif op=='acceptone':
    proposed=req['proposed']
    if validate(proposed):raise ValueError('Неверное предложение')
    chosen=next(n for n in proposed['nodes'] if n['id']==req['id'])
    p['versions']['draft']=deepcopy({k:v for k,v in p.items() if k!='versions'})
    p['versions']['proposed']=deepcopy({k:v for k,v in proposed.items() if k!='versions'})
    p['nodes']=[n for n in p['nodes'] if n['id']!=chosen['id']]+[deepcopy(chosen)]
    ids={n['id'] for n in p['nodes']};edgeids={c['id'] for c in p['connections']}
    p['connections'] += [deepcopy(c) for c in proposed['connections'] if c['src'] in ids and c['dst'] in ids and c['id'] not in edgeids]
    p['decisions']=[d for d in p['decisions'] if d.get('rule_id')!=chosen['rule']]+[d for d in proposed['decisions'] if d.get('rule_id')==chosen['rule']]
    if chosen['type']=='api':p['permissions']=deepcopy(proposed['permissions'])
    p=touched(p)
   elif op=='accept':
    p['versions']['draft']=deepcopy({k:v for k,v in p.items() if k!='versions'})
    proposed=req['proposed']
    if validate(proposed):raise ValueError('Неверное предложение')
    p['versions']['proposed']=deepcopy({k:v for k,v in proposed.items() if k!='versions'});versions=p['versions'];p=deepcopy(proposed);p['versions']=versions;p['stage']='final'
   elif op=='add':p=add_node(p,req['type'],req['zone'])
   elif op=='delete':p=delete_node(p,req['id'])
   elif op=='reject':p=reject(p,req['id'],req.get('reason',''))
   elif op=='update':
    for i,n in enumerate(p['nodes']):
     if n['id']==req['id']:p['nodes'][i]=req['node']
    p=touched(p)
   elif op=='link':p['connections'].append(req['connection']);p=touched(p)
   elif op=='policy':p['permissions']=req['permissions'];p=touched(p)
   elif op=='edge':
    p['connections']=[req['connection'] if c['id']==req['id'] else c for c in p['connections']];p=touched(p)
   elif op=='unlink':p['connections']=[c for c in p['connections'] if c['id']!=req['id']];p=touched(p)
   elif op=='probe':extra={'probe':dict(network_allowed=network(p,req['src'],req['dst'],'TCP',req['port']),own_object=authorize(p,'customer','read','order',req['owner']))}
   elif op=='copy':p['id']='COPY-'+uuid.uuid4().hex[:8];p['name']+=' (копия)';p['versions']={};p=touched(p)
   elif op=='recalculate':p['stale']=False
   elif op=='save':
    p['versions'][p.get('stage','draft')]={k:deepcopy(v) for k,v in p.items() if k!='versions'}
    save_json(ROOT/'saved'/(safe_id(p['id'])+'.json'),p)
   elif op=='export':return self.send(dict(json=p,svg=diagram(p),html=card(p)))
   errors=validate(p)
   if errors:return self.send(dict(errors=errors),code=400)
   return self.send(dict(project=p,questions=questions(p),analysis=analyze(p),svg=diagram(p,req.get('layer','all'),req.get('context',False)),**extra))
  except (ValueError,TypeError,KeyError,OSError,StopIteration) as error:return self.send(dict(error=str(error)),code=400)
def main():
 print('ArchLab: http://127.0.0.1:8767 — остановка Ctrl+C')
 ThreadingHTTPServer(('127.0.0.1',8767),Handler).serve_forever()
if __name__=='__main__':main()
