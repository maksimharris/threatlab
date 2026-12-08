"""Self-contained SVG and HTML exports derived from the same project."""
import json
from html import escape as E
from .models import ZONES,digest
from .analysis import analyze

def diagram(p,layer='all',context=False):
 nodes=p['nodes'];height=max([n['y']+100 for n in nodes]+[520]);w=1400
 lines=[f'<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 {w} {height+50}" role="img"><style>text{{font:13px Arial}} .title{{font:bold 18px Arial}}</style><defs><marker id="arrow" markerWidth="10" markerHeight="8" refX="9" refY="4" orient="auto"><path d="M0 0L10 4L0 8" fill="#52647c"/></marker></defs>',f'<rect width="100%" height="100%" fill="#f6f8fc"/><text x="20" y="26" class="title">{E(p["name"])} — {E(p["id"])} v{p["version"]}</text><text x="20" y="50">Области контроля ≠ обязательные подсети. Сплошная линия: соединение; пунктир: события/копии. TLS завершается у получателя.</text>']
 for i,z in enumerate(ZONES):lines.append(f'<rect x="{i*280+4}" y="70" width="272" height="{height-65}" rx="12" fill="{["#e9edf4","#dcebf6","#e4f2ee","#dcebf6","#e8e5f5"][i]}"/><text x="{i*280+20}" y="98">{E(z)}</text>')
 lookup={n['id']:n for n in nodes}
 for c in p['connections']:
  if layer!='all' and c['layer']!=layer:continue
  s=lookup.get(c['src']);t=lookup.get(c['dst'])
  if not s or not t:continue
  if context and s['zone']!='Internet' and t['zone']!='Internet':continue
  x=s['x']+110;y=s['y']+32;tx=t['x'];ty=t['y']+32
  lines.append(f'<g data-edge="{E(c["id"])}"><path d="M{x} {y} C{x+90} {y} {tx-90} {ty} {tx} {ty}" fill="none" stroke="#52647c" stroke-width="2" stroke-dasharray="{5 if c["layer"] in ["logs","backup"] else 0}" marker-end="url(#arrow)"/><title>{E(json.dumps(c,ensure_ascii=False))}</title><text x="{(x+tx)/2}" y="{(y+ty)/2-5}" font-size="10">{E(c["transport"])}:{c["destination_port"]} {E(c["layer"])} TLS={str(c["tls"]).lower()}</text></g>')
 for n in nodes:
  if context and n['zone']!='Internet' and n['type']!='api':continue
  lines.append(f'<g data-node="{E(n["id"])}" cursor="pointer"><rect x="{n["x"]}" y="{n["y"]}" width="230" height="65" rx="8" fill="white" stroke="#355377"/><text x="{n["x"]+10}" y="{n["y"]+23}">{E(n["name"][:28])}</text><text x="{n["x"]+10}" y="{n["y"]+45}">{E(n["id"])} [{E(n.get("managed_by","customer"))}]</text><title>{E(json.dumps(n,ensure_ascii=False))}</title></g>')
 return ''.join(lines)+'</svg>'

def card(p):
 a=analyze(p);j=lambda v:E(json.dumps(v,ensure_ascii=False,indent=2))
 from .models import ROOT
 responsibility=json.loads((ROOT/'documents/responsibility.json').read_text(encoding='utf-8')) if (ROOT/'documents/responsibility.json').exists() else []
 sections=[('Матрица ответственности: собственная / IaaS / PaaS / SaaS',responsibility),('Паспорт и требования',{k:p.get(k) for k in ['id','name','version','purpose','owner','constraints','stage']}),('Ответы и обязанности размещения',p['answers']),('Активы, хранение и сроки',p['assets']),('Соединения и интеграции',p['connections']),('Идентичности и права',p['identities']+p['permissions']),('Решения: ответы → правила → эффекты и ограничения',p['decisions']),('Результаты проверок и задачи',a),('Ручные отклонения и ограничения',p.get('rejections',[]))]
 text=''.join(f'<h2>{E(title)}</h2><pre>{j(value)}</pre>' for title,value in sections)
 return '<!doctype html><meta charset="utf-8"><title>ArchLab</title><style>body{font:16px Arial;max-width:1450px;margin:32px auto;color:#18324b}pre{white-space:pre-wrap;background:#f1f5f9;padding:16px}svg{width:100%}h1,h2{color:#143c65}</style>'+f'<h1>{E(p["name"])} — {E(p["id"])} v{p["version"]}</h1><p>Дата: 08.12.2026. Правила 1.0. SHA-256 исходных ответов: {digest(p["answers"])}</p><h2>{E(a["status"])}</h2>'+''.join('<h2>Слой: '+layer+'</h2>'+diagram(p,layer) for layer in ['network','admin','logs','backup'])+text+'<h2>Вывод</h2><p>Законные функции: публичное чтение и операции своей роли. Прямые неописанные соединения запрещены по умолчанию. При компрометации публичного узла остаётся разрешённый путь к API; объектную авторизацию проверяют отдельно. Unknown, ошибки и ручные отклонения требуют действий владельца до внедрения. Восстановление подтверждается бизнес-операцией, RPO и полным простоем RTO. Это результат реализованных учебных правил, не сертификация.</p>'
