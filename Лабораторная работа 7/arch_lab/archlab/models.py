"""Shared storage and canonical data model, independent of presentation."""
import json, hashlib, re
from pathlib import Path
ROOT=Path(__file__).resolve().parents[1]
ZONES=['Internet','Периметр № 1','DMZ','Периметр № 2','Internal']
def read(name):return json.loads((ROOT/'data'/name).read_text(encoding='utf-8-sig'))
def digest(value):return hashlib.sha256(json.dumps(value,ensure_ascii=False,sort_keys=True,separators=(',',':')).encode()).hexdigest()
def save_json(path,value):
 path.parent.mkdir(parents=True,exist_ok=True)
 path.write_text(json.dumps(value,ensure_ascii=False,indent=2),encoding='utf-8')
def safe_id(value):
 if not isinstance(value,str) or not re.fullmatch(r'[A-Za-z0-9_-]{1,60}',value):raise ValueError('id: допустимы только буквы ASCII, цифры, _ и -')
 return value
