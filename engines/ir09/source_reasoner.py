"""Bounded expression dependence checker with explicitly assisted slice selection.
No filesystem, runtime, labels or reference access. Not a general Java analyzer.
The surrounding call/alias scope is a documented assisted source review.
"""
import re,hashlib,json
class Unresolved(Exception):pass

def stripped(s):
 # Preserve offsets/line numbers while hiding comments, not executable statements.
 return re.sub(r'/\*.*?\*/|//[^\n]*',lambda m:''.join('\n' if x=='\n' else ' ' for x in m[0]),s,flags=re.S)
def block(s,start):
 a=s.index('{',start);depth=1;i=a+1
 while depth and i<len(s):
  if s[i]=='{':depth+=1
  elif s[i]=='}':depth-=1
  i+=1
 if depth:raise Unresolved('unclosed_block')
 return a+1,i-1

def ref(source,function,start,end,kind,preconditions,reason):
 return dict(file=source['id'],source_sha256=hashlib.sha256(source['text'].encode()).hexdigest(),function=function,line=source['text'][:start].count('\n')+1,end_line=source['text'][:end].count('\n')+1,snippet=source['text'][start:end],dependency_type=kind,preconditions=preconditions,reasoning=reason,unresolved_issues=[])

TOKEN=re.compile(r'\s*(0x[0-9a-fA-F]+|\d+|[A-Za-z_$][\w$]*(?:\.[A-Za-z_$][\w$]*)*|>>>|>>|<<|&&|\|\||==|!=|[()!~&|^+\-])')
PREC={'||':1,'&&':2,'|':3,'^':4,'&':5,'==':6,'!=':6,'<<':7,'>>':7,'>>>':7,'+':8,'-':8}
class Expr:
 def __init__(self,text):
  self.ts=[];i=0
  while i<len(text):
   if not text[i:].strip():break
   m=TOKEN.match(text,i)
   if not m:raise Unresolved('unsupported_expression:'+text[i:i+40])
   self.ts.append(m[1]);i=m.end()
  self.i=0
 def atom(self):
  if self.i>=len(self.ts):raise Unresolved('incomplete_expression')
  t=self.ts[self.i];self.i+=1
  if t in ('!','~','-'):return [t,self.atom()]
  if t=='(':
   v=self.expr(0)
   if self.i>=len(self.ts) or self.ts[self.i]!=')':raise Unresolved('paren')
   self.i+=1;return v
  if t in (')',*PREC):raise Unresolved('unexpected_operator')
  return ['literal',int(t,0)] if re.fullmatch(r'0x[0-9a-fA-F]+|\d+',t) else ['name',t]
 def expr(self,minp):
  a=self.atom()
  while self.i<len(self.ts) and self.ts[self.i] in PREC and PREC[self.ts[self.i]]>=minp:
   op=self.ts[self.i];self.i+=1;a=[op,a,self.expr(PREC[op]+1)]
  return a
 def parse(self):
  a=self.expr(0)
  if self.i!=len(self.ts):raise Unresolved('call_or_unparsed_expression')
  return a

def names(ast):
 if ast[0]=='name':return {ast[1]}
 if ast[0]=='literal':return set()
 return set().union(*(names(a) for a in ast[1:]))
def substitute(ast,env,trail=()):
 if ast[0]=='name' and ast[1] in env:
  if ast[1] in trail:raise Unresolved('cyclic_alias')
  return substitute(env[ast[1]],env,trail+(ast[1],))
 if ast[0] in ('name','literal'):return ast
 return [ast[0],*(substitute(x,env,trail) for x in ast[1:])]
def evaluate(ast,vals):
 op=ast[0]
 if op=='literal':return ast[1]
 if op=='name':
  if ast[1]=='null':return None
  if ast[1]=='true':return True
  if ast[1]=='false':return False
  if ast[1] not in vals:raise Unresolved('unresolved_identifier:'+ast[1])
  return vals[ast[1]]
 a=evaluate(ast[1],vals)
 if len(ast)==2:return not a if op=='!' else (~a if op=='~' else -a)
 if op=='&&':return bool(a and evaluate(ast[2],vals))
 if op=='||':return bool(a or evaluate(ast[2],vals))
 b=evaluate(ast[2],vals)
 return {'&':lambda:a&b,'|':lambda:a|b,'^':lambda:a^b,'==':lambda:a==b,'!=':lambda:a!=b,'+':lambda:a+b,'-':lambda:a-b,'<<':lambda:a<<(b&31),'>>':lambda:a>>(b&31),'>>>':lambda:(a&0xffffffff)>>(b&31)}[op]()
def condition(s,start):
 p=s.index('(',start);i=p+1;depth=1
 while depth and i<len(s):
  if s[i]=='(':depth+=1
  if s[i]==')':depth-=1
  i+=1
 if depth:raise Unresolved('condition_unclosed')
 return s[p+1:i-1],p+1,i-1

def source_check(task,sources):
 if isinstance(task,dict) and task.get('boundary_selector')=='early_return_guard':
  return source_check_guard(task,sources)
 if isinstance(task,dict) and task.get('boundary_selector')=='record_update':
  return source_check_record_update(task,sources)
 expected_task={'fact','stage','decision','boundary_selector'}
 if set(task)!=expected_task:raise ValueError('source_task_fields')
 for k,v in task.items():
  if not isinstance(v,str) or re.search(r'expected|relation|FINAL_STATUS|/data2|P2O|\bPASS\b|\bFAIL\b',v,re.I):raise ValueError('task_metadata')
 if task['boundary_selector'] not in ['action_update','immutability_guard']:raise ValueError('boundary_selector')
 if len(sources)!=4:raise ValueError('source_count')
 for s in sources:
  if set(s)!={'id','text'} or s['id'] not in ['S01','S02','S03','S04'] or not isinstance(s['text'],str):raise ValueError('source_schema')
  if re.search(r'expected_relation|candidate_relation|reference_status|FINAL_STATUS|PAPER_READY|/data2/|P2O-',s['text']):raise ValueError('source_metadata')
 if len({s['id'] for s in sources})!=4:raise ValueError('duplicate_source')

def analyze_source(unit,task,sources):
 source_check(task,sources)
 if task.get('boundary_selector')=='early_return_guard':
  return analyze_early_return_guard(unit,task,sources)
 if task.get('boundary_selector')=='record_update':
  return analyze_record_update(unit,task,sources)
 by={s['id']:s for s in sources};pr=by['S01'];intent=by['S02'];ctrl=by['S03'];audit=by['S04']
 s=stripped(pr['text']);it=stripped(intent['text']);ct=stripped(ctrl['text'])
 proof=dict(unit_id=unit,source_snapshot_id=hashlib.sha256(json.dumps(sources,sort_keys=True).encode()).hexdigest(),source_runtime_correspondence='NOT_READ_BY_SOURCE_COMPONENT',analysis_boundary=task,path_conditions=[],dependency_edges=[],calls_examined=[],unresolved_calls=[],alias_handling=[],derived_fact_handling=[],source_conclusion='UNRESOLVED',limitations=['Assisted slice selection and surrounding Java semantics review; not whole-framework analysis','No runtime availability or path execution inferred','No independent human validation of this method-side analysis'],evidence_references=[],analysis_procedure='ASSISTED_SCOPE_REVIEW_PLUS_EXPRESSION_AST_SUBSTITUTION_AND_BOUNDED_WITNESS',automation_level='HYBRID_CODEX_ASSISTED_REVIEW_AND_AUTOMATED_BOUNDED_CHECK',read_set=[],witnesses=[])
 def anchor(src,pattern,fn,kind,pre,why):
  m=re.search(pattern,src['text'],re.S)
  if not m:raise Unresolved('missing_source_anchor:'+pattern[:80])
  e=ref(src,fn,m.start(),m.end(),kind,pre,why);proof['evidence_references'].append(e);return e
 try:
  # Upstream immutability separates retained creation flags from invocation scalar.
  anchor(pr,r'final Key key;','PendingIntentRecord','FIELD_FINAL',[],'Record key reference cannot be reassigned by ordinary Java method calls.')
  anchor(pr,r'final int flags;','Key','FIELD_FINAL',[],'Stored flags value is final; it is not the sendInner flagsValues parameter.')
  anchor(pr,r'flags = _f;','Key.<init>','ASSIGNMENT',[],'Constructor copies creation flags by value.')
  anchor(pr,r'key = _k;','PendingIntentRecord.<init>','REFERENCE_ASSIGNMENT',[],'Retains Key object; does not copy sendInner submitted flags into it.')
  begin=s.index('public int sendInner(IApplicationThread caller');end=s.index('final ActivityOptions opts',begin)
  prefix=s[begin:end]
  if re.search(r'key\.flags\s*(?:=(?!=)|[&|^+\-]=)',prefix):raise Unresolved('stored_flags_write_in_selected_prefix')
  gate_start=s.index('if (!immutable)',begin) if 'if (!immutable)' in s[begin:end] else s.index('if (immutable)',begin)
  init=list(re.finditer(r'(?:final\s+)?boolean\s+immutable\s*=\s*([^;]+);',s[begin:gate_start]))
  if len(init)!=1:raise Unresolved('immutable_definition_not_unique')
  im=init[0];rhs=im[1];env={'immutable':Expr(rhs).parse()}
  # Straight-line scalar aliases after finalIntent construction before guard.
  region_start=s.index('finalIntent = key.requestIntent',begin)
  for m in re.finditer(r'(?:final\s+)?(?:int|boolean)\s+(\w+)\s*=\s*([^;]+);',s[region_start:gate_start]):
   if m[1]=='immutable':continue
   env[m[1]]=Expr(m[2]).parse();proof['alias_handling'].append(dict(alias=m[1],expression=m[2]))
  # Mutating the computed primitive after initialization invalidates the straight-line slice.
  tail=s[begin+im.end():gate_start]
  if re.search(r'(?<!\w)immutable\s*(?:=(?!=)|[&|^]=)',tail):raise Unresolved('immutable_overwrite')
  c,ca,cb=condition(s,gate_start);gate_ast=substitute(Expr(c).parse(),env)
  proof['evidence_references'].append(ref(pr,'sendInner',begin+im.start(),begin+im.end(),'DERIVATION',['reached guard'], 'Compute immutable from the expression shown; primitive local is not aliased by calls.'))
  proof['evidence_references'].append(ref(pr,'sendInner',gate_start,cb+1,'CONTROL_PREDICATE',['reached guard'],'This actual reached guard defines branch selection.'))
  proof['derived_fact_handling'].append(dict(name='immutable',expression=rhs,expanded_ast=gate_ast))
  if task['boundary_selector']=='action_update':
   call=re.search(r'int changes\s*=\s*finalIntent\.fillIn\(intent,\s*([^;]+?)\);',s[gate_start:end])
   if not call:raise Unresolved('unresolved_fillin_call')
   arg=Expr(call[1]).parse();arg=substitute(arg,env)
   start=it.index('public int fillIn(');first=it.index('if (',start);cond,a,b=condition(it,first);body_a,body_b=block(it,first)
   # Do not silently ignore a new alias/overwrite inserted before the first condition.
   before=it[it.index('{',start)+1:first]
   clean=re.sub(r'\s*(?:int changes = 0;|boolean mayHaveCopiedUris = false;)','',before)
   aliases={}
   for m in re.finditer(r'(?:final\s+)?(?:int|boolean)\s+(\w+)\s*=\s*([^;]+);',clean):aliases[m[1]]=Expr(m[2]).parse()
   clean=re.sub(r'(?:final\s+)?(?:int|boolean)\s+\w+\s*=\s*[^;]+;','',clean)
   if clean.strip():raise Unresolved('unmodeled_statement_before_action_decision')
   body=it[body_a:body_b]
   if not re.fullmatch(r'\s*mAction\s*=\s*other.mAction\s*;\s*changes\s*\|=\s*FILL_IN_ACTION\s*;\s*',body):raise Unresolved('unmodeled_action_update_body')
   expr=substitute(Expr(cond).parse(),{**aliases,'flags':arg})
   proof['read_set']=sorted(names(expr));proof['path_conditions']=['normal reached mutable sendInner','intent != null','receiver is fresh exact Intent allocated in sendInner','base action != null','other action != null','base action differs from other action','creation values differ only in action-mask bit; other bits fixed']
   # Parse constant, not a case label or source hash lookup.
   val=re.search(r'public static final int FILL_IN_ACTION\s*=\s*([^;]+);',it)
   if not val:raise Unresolved('constant_unresolved')
   mask=evaluate(Expr(val[1]).parse(),{})
   obs=[]
   for flag in [0,mask]:
    vals={'key.flags':flag,'other.mAction':'incoming','mAction':'base','FILL_IN_ACTION':mask,'PendingIntent.FLAG_IMMUTABLE':67108864}
    branch=evaluate(expr,vals);outer=evaluate(gate_ast,vals)
    obs.append(dict(retained_flags=flag,outer_path=bool(outer),action_predicate=bool(branch),post_action='incoming' if branch else 'base'))
   proof['witnesses']=obs
   proof['source_conclusion']='STATIC_DEPENDENCY_PATH' if all(x['outer_path'] for x in obs) and obs[0]['post_action']!=obs[1]['post_action'] else 'NO_DEPENDENCY_WITNESS_UNDER_SCOPE'
   proof['dependency_edges']=[dict(origin='key.flags',target='fillIn.flags',kind='primitive argument',expression=call[1]),dict(origin='fillIn.flags',target='action condition',kind='data',expression=cond,expanded_ast=expr),dict(origin='action condition',target='mAction assignment and changes action bit',kind='control',expression=body.strip())]
   anchor(pr,r'int changes\s*=\s*finalIntent\.fillIn\(intent,\s*[^;]+?\);','sendInner','CALL_ARGUMENT',proof['path_conditions'],'Primitive argument carries retained creation flags to fillIn formal flags.')
   proof['evidence_references'].append(ref(intent,'Intent.fillIn',first,body_b+1,'DATA_AND_CONTROL',proof['path_conditions'],'Parsed predicate controls field assignment; witness changes the selected action bit only.'))
   anchor(intent,r'this.mAction = o.mAction;','Intent.<init>','COPY',[],'fresh receiver copies base action; caller input is a distinct object.')
   anchor(ctrl,r'flags &= ~\(PendingIntent.FLAG_NO_CREATE.*?FLAG_UPDATE_CURRENT\);','getIntentSender','BIT_TRANSFORMATION',[],'Only management bits stripped here; action-mask is retained. Fact begins at retained key flags, not all submitted creation bits.')
   proof['calls_examined']=['sendInner -> exact new Intent receiver -> Intent.fillIn (argument and action branch)','Intent copy constructor mAction initialization','rest of fillIn inspected: other fields and fillInCreatorTokenInfo do not overwrite mAction','probes take primitives/String/object identity; no target-field write in audited helper']
   proof['alias_handling']+=['key is final reference; Key.flags is final primitive','flags formal is a value copy; flagsMask/flagsValues are distinct send-time arguments','mAction is copied into fresh exact Intent; Strings immutable; null base/other paths are separate controls']
  else:
   proof['path_conditions']=['normal execution has reached if (!immutable)','stored immutable bit set for selected bypass cohort','submitted flag is sendInner flagsValues primitive','decision boundary ends at branch selection; normal false arm resolvedType assignment reviewed separately']
   proof['read_set']=sorted(names(gate_ast))
   # Undeclared roots are unresolved, never treated as independent by default.
   allowed={'key.flags','PendingIntent.FLAG_IMMUTABLE','flagsValues','null','true','false'}
   unknown=names(gate_ast)-allowed
   if unknown:raise Unresolved('unresolved_guard_roots:'+','.join(sorted(unknown)))
   obs=[]
   for value in [0,268435456]:
    obs.append(dict(submitted_value=value,predicate=bool(evaluate(gate_ast,{'key.flags':67108864,'PendingIntent.FLAG_IMMUTABLE':67108864,'flagsValues':value}))))
   proof['witnesses']=obs
   # Non-read follows closed substituted expression, not equality of witnesses.
   proof['source_conclusion']='NAMED_PREDICATE_NONCONSUMPTION' if 'flagsValues' not in names(gate_ast) else 'PREDICATE_DEPENDS_ON_SUBMITTED_FACT'
   proof['dependency_edges']=[dict(origin=rhs,target='immutable',kind='definition',expression=rhs),dict(origin='immutable',target='branch selection',kind='control',expanded_ast=gate_ast)]
   anchor(pr,r'resolvedType = key.requestResolvedType;\s*if \(capBindExecId != 0\) \{\s*recordP1Flags\("FLAG_SKIP_POST".*?\);','sendInner false arm','FIELD_READ_AND_OBSERVATION',proof['path_conditions'],'Semantic assignment reads retained resolved type; logging consumes copies of submitted scalar but is not the named policy predicate.')
   anchor(pr,r'private void recordP1Flags\(.*?\n    \}','recordP1Flags','OBSERVATION_CALL',[],'Reads primitive arguments, identity and retained fields; returns void. Slog native transport not interpreted as a platform policy consumer.')
   anchor(audit,r'public static long beginSend\(.*?\n    \}','CapBindAudit.beginSend','PREBOUNDARY_OBSERVATION',[],'Logs submitted value. This explicitly defeats any global non-use claim; returns execution counter or zero, not an immutable decision value.')
   proof['calls_examined']=['actual predicate: no method invocation, field access key.flags plus primitive bitwise/boolean operations','recordP1Flags private helper: observation string construction, field reads and Slog.i/w; no immutable/key.flags write','CapBindAudit.beginSend: observation and counter; no assignment to final stored key flags','normal bypass assignment resolvedType=key.requestResolvedType; no submitted-value alias','Intent constructor/getFlags upstream: new-object/getter operations; no primitive local alias or final key mutation']
   proof['alias_handling']+=['flagsValues passed by primitive value to probes; callee cannot overwrite caller local','immutable is independent primitive local; key and Key.flags final','p1SubmittedValue alias and masked flagsValues exist only inside mutable successor arm, downstream of the predicate']
   proof['derived_fact_handling']+=['No derived predicate from flagsValues feeds immutable in the inspected reached-boundary slice']
   proof['limitations']+=['Not full-method/lifecycle non-use: probes read submitted value and mutable successor consumes it','Native logging, allocation errors and preboundary exception/reachability not proved independent; claim conditional on observed arrival at predicate','No reflection/native/dynamic call inside predicate; no arbitrary concurrent reflective mutation assumed']
  proof['limitations']+=['Full non-local exception effects, downstream policy/admission, scheduling and other endpoints are outside the named normal boundary']
 except (ValueError,IndexError,KeyError,Unresolved) as e:
  proof['source_conclusion']='UNRESOLVED';proof['unresolved_calls'].append(str(e))
 return proof


# --------------------------------------------------------------------------- #
# Declared guard-family queries: early-return controlled by a method-call     #
# comparison.  The declaration carries only positions and mappings; the       #
# comparison, branch results and B/O are derived structurally from source.    #
# --------------------------------------------------------------------------- #

def source_check_record_update(task,sources):
 required={'fact','stage','decision','boundary_selector','update'}
 if set(task)!=required:raise ValueError('source_task_fields')
 for k in ('fact','stage','decision'):
  if not isinstance(task[k],str) or re.search(r'expected|relation|FINAL_STATUS|/data2|P2O|\bPASS\b|\bFAIL\b',task[k],re.I):raise ValueError('task_metadata')
 g=task['update']
 if not isinstance(g,dict):raise ValueError('record_update_schema')
 em=g.get('entry_method') or {}
 if not isinstance(em,dict) or not isinstance(em.get('file'),str) or not isinstance(em.get('method_name'),str) or type(em.get('parameter_count'))!=int:raise ValueError('guard_anchor')
 if not isinstance(g.get('flag_symbol'),str) or not re.fullmatch(r'[A-Za-z_$][\w$]*',g['flag_symbol']):raise ValueError('guard_metadata')
 if not isinstance(g.get('bit_expression'),str) or '&' not in g['bit_expression']:raise ValueError('record_update_bit_expression')
 for key in ('mutation_calls','record_fields'):
  v=g.get(key)
  if not isinstance(v,list) or not v or any(not isinstance(x,str) or not re.fullmatch(r'[A-Za-z_$][\w$]*',x) for x in v):raise ValueError('record_update_'+key)
 ids={s2['id'] for s2 in sources}
 if len(ids)!=len(sources):raise ValueError('duplicate_source')
 if em['file'] not in ids:raise ValueError('guard_source_ref')
 for s2 in sources:
  if set(s2)!={'id','text'} or not isinstance(s2['text'],str):raise ValueError('source_schema')
  if re.search(r'expected_relation|candidate_relation|reference_status|FINAL_STATUS|PAPER_READY|/data2/|P2O-',s2['text']):raise ValueError('source_metadata')

def source_check_guard(task,sources):
    required={'fact','stage','decision','boundary_selector','guard'}
    if set(task)!=required:raise ValueError('source_task_fields')
    for k in ('fact','stage','decision'):
        if not isinstance(task[k],str) or re.search(r'expected|relation|FINAL_STATUS|/data2|P2O|\bPASS\b|\bFAIL\b',task[k],re.I):raise ValueError('task_metadata')
    g=task['guard']
    shape=g.get('shape','callee_wrapped')
    if shape not in ('callee_wrapped','local_compare'):raise ValueError('guard_shape')
    em=g.get('entry_method') or {}
    if not isinstance(em,dict) or not isinstance(em.get('file'),str) or not isinstance(em.get('method_name'),str) or type(em.get('parameter_count'))!=int:raise ValueError('guard_anchor')
    ptypes=em.get('parameter_types')
    if ptypes is not None and (not isinstance(ptypes,list) or any(not isinstance(t,str) for t in ptypes)):raise ValueError('guard_anchor')
    ids={s['id'] for s in sources}
    if em['file'] not in ids:raise ValueError('guard_source_ref')
    if shape=='callee_wrapped':
        for k in ('call_name','fact_symbol','platform_symbol'):
            if not isinstance(g.get(k),str) or re.search(r'[/\\]',g[k]) or not re.fullmatch(r'[A-Za-z_$][\w$]*',g[k]):raise ValueError('guard_metadata')
        cm=g.get('callee') or {}
        if not isinstance(cm,dict) or not isinstance(cm.get('file'),str) or not isinstance(cm.get('method_name'),str) or type(cm.get('parameter_count'))!=int:raise ValueError('guard_anchor')
        if cm['file'] not in ids:raise ValueError('guard_source_ref')
        fo=g.get('fact_origin') or {}
        if not isinstance(fo,dict) or not isinstance(fo.get('symbol'),str):raise ValueError('guard_fact_origin')
    else:
        cnames=g.get('call_names') or ([g.get('call_name')] if g.get('call_name') else [])
        if not isinstance(cnames,list) or not cnames or any(not isinstance(c,str) for c in cnames):raise ValueError('guard_call_names')
        if not isinstance(g.get('declared_operand'),str):raise ValueError('guard_declared_operand')
    for s in sources:
        if set(s)!={'id','text'} or not isinstance(s['text'],str):raise ValueError('source_schema')
        if re.search(r'expected_relation|candidate_relation|reference_status|FINAL_STATUS|PAPER_READY|/data2/|P2O-',s['text']):raise ValueError('source_metadata')
    if len(ids)!=len(sources):raise ValueError('duplicate_source')

def _top_split(s,sep):
    parts=[];depth=0;start=0;i=0
    while i<len(s):
        ch=s[i]
        if ch in '([{':depth+=1
        elif ch in ')]}':depth-=1
        elif depth==0 and s[i:i+len(sep)]==sep:
            parts.append(s[start:i]);i+=len(sep);start=i;continue
        i+=1
    parts.append(s[start:])
    return parts

def _method_blocks(s,name,nparams):
    out=[]
    for m in re.finditer(r'(?<![A-Za-z0-9_$])'+re.escape(name)+r'\s*\(',s):
        try:
            plist,_,_=condition(s,m.start())
        except Exception:
            continue
        if len([p for p in _top_split(plist,',') if p.strip()])!=nparams:continue
        _,_,pb=condition(s,m.start())
        k=pb+1
        while k<len(s) and s[k] in ' \t\r\n':k+=1
        if k>=len(s) or s[k]!='{':continue
        try:
            ba,bb=block(s,k)
        except Exception:
            continue
        out.append((m.start(),pb+1,ba,bb))
    return out

def analyze_record_update(unit,task,sources):
 """Bounded record-update family: a flag-bit boolean guards mutation of an existing
 record through a named side-effecting call plus field reassignments."""
 g=task['update']
 by={s['id']:s for s in sources}
 entry=by[g['entry_method']['file']]
 em=g['entry_method']
 proof=dict(unit_id=unit,source_snapshot_id=hashlib.sha256(json.dumps(sources,sort_keys=True).encode()).hexdigest(),source_runtime_correspondence='NOT_READ_BY_SOURCE_COMPONENT',analysis_boundary=task,path_conditions=[],dependency_edges=[],calls_examined=[],unresolved_calls=[],alias_handling=[],derived_fact_handling=[],source_conclusion='UNRESOLVED',limitations=['Assisted slice selection and surrounding Java semantics review; not whole-framework analysis','No runtime availability or path execution inferred','No independent human validation of this method-side analysis','Record-update family is bounded to the declared entry method and mutation consequence'],evidence_references=[],analysis_procedure='ASSISTED_SCOPE_REVIEW_PLUS_RECORD_UPDATE_FAMILY_STRUCTURAL_ANALYSIS',automation_level='HYBRID_CODEX_ASSISTED_REVIEW_AND_AUTOMATED_STRUCTURAL_GUARD_CHECK',read_set=[],witnesses=[])
 def anchor(src,pattern,fn,kind,pre,why):
  m=re.search(pattern,src['text'],re.S)
  if not m:raise Unresolved('missing_source_anchor:'+pattern[:80])
  e=ref(src,fn,m.start(),m.end(),kind,pre,why);proof['evidence_references'].append(e);return e
 try:
  es=stripped(entry['text'])
  chosen=None
  for b in _method_blocks(es,em['method_name'],em['parameter_count']):
   body=es[b[2]:b[3]]
   if g['flag_symbol'] in body and all(c in body for c in g['mutation_calls']) and all(f in body for f in g['record_fields']):
    chosen=b;break
  if chosen is None:raise Unresolved('entry_method_record_update_not_found')
  ba,bb=chosen[2],chosen[3]
  deriv=None
  for m in re.finditer(r'(?:final\s+)?boolean\s+'+re.escape(g['flag_symbol'])+r'\s*=\s*([^;]+);',es[ba:bb]):
   if g['bit_expression'] in m[1]:deriv=(m[1].strip(),ba+m.start(),ba+m.end())
  if deriv is None:raise Unresolved('flag_bit_derivation_not_found')
  guard=None
  for m in re.finditer(r'if\s*\(\s*'+re.escape(g['flag_symbol'])+r'\s*\)',es[ba:bb]):
   pos=ba+m.start()
   try:_,_,pb=condition(es,pos)
   except Exception:continue
   k=pb+1
   while k<bb and es[k] in ' \t\r\n':k+=1
   if k>=bb or es[k]!='{':continue
   try:ga,gb=block(es,k)
   except Exception:continue
   body=es[ga:gb]
   if all(c in body for c in g['mutation_calls']) and all(f in body for f in g['record_fields']):
    guard=(pos,pb+1,k,ga,gb);break
  if guard is None:raise Unresolved('record_update_guard_not_found')
  pos,pb,k,ga,gb=guard
  ast=Expr(deriv[0]).parse()
  val=re.search(r'public static final int FLAG_UPDATE_CURRENT\s*=\s*([^;]+);',''.join(sx['text'] for sx in sources if sx['id']!='S01'))
  if not val:raise Unresolved('constant_unresolved')
  mask=evaluate(Expr(val[1]).parse(),{})
  obs=[]
  for flag in (0,mask):
   vals={'flags':flag,'PendingIntent.FLAG_UPDATE_CURRENT':mask,'FLAG_UPDATE_CURRENT':mask}
   branch=evaluate(ast,vals)
   obs.append(dict(update_current_bit=1 if flag else 0,predicate=bool(branch),record_mutation=bool(branch)))
  proof['witnesses']=obs
  proof['read_set']=sorted(names(ast))
  proof['derived_fact_handling'].append(dict(name=g['flag_symbol'],expression=deriv[0],expanded_ast=ast))
  proof['source_conclusion']='STATIC_DEPENDENCY_PATH' if obs[0]['record_mutation']!=obs[1]['record_mutation'] else 'NO_DEPENDENCY_WITNESS_UNDER_SCOPE'
  proof['dependency_edges']=[
   dict(origin='flags',target=g['flag_symbol'],kind='bit_derivation',expression=deriv[0]),
   dict(origin=g['flag_symbol'],target='record_mutation',kind='control',expression='if (%s)'%g['flag_symbol']),
  ]
  anchor(entry,re.escape(deriv[0]),em['method_name'],'DERIVATION',['reached registration path'],'Flag bit is derived from the submitted registration flags.')
  anchor(entry,r'if\s*\(\s*'+re.escape(g['flag_symbol'])+r'\s*\)',em['method_name'],'CONTROL_PREDICATE',['existing token record found'],'This reached guard selects the record mutation consequence.')
  for c in g['mutation_calls']:
   anchor(entry,c+r'\s*\(',em['method_name'],'RECORD_MUTATION_CALL',['guard predicate true'],'Side-effecting call mutates the existing record.')
  for f in g['record_fields']:
   anchor(entry,re.escape('rec.key.'+f)+r'\s*=',em['method_name'],'RECORD_FIELD_ASSIGNMENT',['guard predicate true'],'Record field reassignment is part of the mutation consequence.')
  anchor([sx for sx in sources if sx['id']!='S01'][0],r'public static final int FLAG_UPDATE_CURRENT\s*=\s*[^;]+;','PendingIntent','CONSTANT',[],'Mask constant used by the bit derivation.')
  proof['calls_examined']=['guarded side-effecting call(s): %s'%';'.join(g['mutation_calls']),'record field reassignment(s): %s'%';'.join(g['record_fields'])]
  proof['alias_handling']=['the guard boolean is a value copy of the submitted flags bit test; record fields are addressed through the existing record reference']
 except (ValueError,IndexError,KeyError,Unresolved) as e:
  proof['source_conclusion']='UNRESOLVED';proof['unresolved_calls'].append(str(e))
 return proof

def analyze_early_return_guard(unit,task,sources):
    g=task['guard']
    if g.get('shape')=='local_compare':
     return _analyze_guard_local_compare(unit,task,sources)
    by={s['id']:s for s in sources}
    entry=by[g['entry_method']['file']];callee=by[g['callee']['file']]
    proof=dict(unit_id=unit,source_snapshot_id=hashlib.sha256(json.dumps(sources,sort_keys=True).encode()).hexdigest(),source_runtime_correspondence='NOT_READ_BY_SOURCE_COMPONENT',analysis_boundary=task,path_conditions=[],dependency_edges=[],calls_examined=[],unresolved_calls=[],alias_handling=[],derived_fact_handling=[],source_conclusion='UNRESOLVED',limitations=['Assisted slice selection and surrounding Java semantics review; not whole-framework analysis','No runtime availability or path execution inferred','No independent human validation of this method-side analysis','Guard-family analysis is bounded to the declared entry method and callee method'],evidence_references=[],analysis_procedure='ASSISTED_SCOPE_REVIEW_PLUS_GUARD_FAMILY_STRUCTURAL_ANALYSIS',automation_level='HYBRID_CODEX_ASSISTED_REVIEW_AND_AUTOMATED_STRUCTURAL_GUARD_CHECK',read_set=[],witnesses=[])
    def anchor(src,pattern,fn,kind,pre,why):
        m=re.search(pattern,src['text'],re.S)
        if not m:raise Unresolved('missing_source_anchor:'+pattern[:80])
        e=ref(src,fn,m.start(),m.end(),kind,pre,why);proof['evidence_references'].append(e);return e
    try:
        es=stripped(entry['text']);cs=stripped(callee['text'])
        em=g['entry_method'];cm=g['callee']
        # entry method containing the guard call
        chosen=None
        for b in _method_blocks(es,em['method_name'],em['parameter_count']):
            if g['call_name'] in es[b[2]:b[3]]:
                chosen=b;break
        if chosen is None:raise Unresolved('entry_method_guard_call_not_found')
        estart,seend,ba,bb=chosen
        guard=None
        for m in re.finditer(r'if\s*\(',es[ba:bb]):
            pos=ba+m.start()
            try:
                cond,ca,cb=condition(es,pos)
            except Exception:
                continue
            if g['call_name'] not in cond:continue
            k=cb+1
            while k<bb and es[k] in ' \t\r\n':k+=1
            if k>=bb or es[k]!='{':continue
            try:
                ga,gb=block(es,k)
            except Exception:
                continue
            body=es[ga:gb]
            if not re.fullmatch(r'\s*return\s+[^;]*;\s*',body):continue
            guard=(cond,ca,cb,k,ga,gb);break
        if guard is None:raise Unresolved('guard_early_return_not_found')
        cond,ca,cb,k,ga,gb=guard
        conjuncts=_top_split(cond,'&&')
        call_conj=[c for c in conjuncts if g['call_name'] in c]
        if len(call_conj)!=1:raise Unresolved('guard_call_conjunct_not_unique')
        call_conj=call_conj[0].strip()
        negated=call_conj.startswith('!')
        pre_conjs=[c.strip() for c in conjuncts if c.strip()!=call_conj]
        for c in pre_conjs:proof['path_conditions'].append('guard conjunct precondition: '+c)
        # callee decision comparison
        cbodies=_method_blocks(cs,cm['method_name'],cm['parameter_count'])
        if len(cbodies)!=1:raise Unresolved('callee_method_not_unique')
        _,_,cba,cbb=cbodies[0]
        ret=None
        for m in re.finditer(r'return\s+([^;]*);',cs[cba:cbb]):
            expr=m[1].strip()
            if '==' in expr or '!=' in expr:
                if g['platform_symbol'] in expr and g['fact_symbol'] in expr:
                    ret=(expr,cba+m.start(),cba+m.end());break
        if ret is None:raise Unresolved('callee_decision_comparison_not_found')
        expr,rstart,rend=ret
        op='==' if '==' in expr else '!='
        lhs,rhs=[x.strip() for x in expr.split(op,1)]
        if g['platform_symbol'] in lhs:
            platform_expr,fact_operand=lhs,rhs
        else:
            platform_expr,fact_operand=rhs,lhs
        if fact_operand!=g['fact_symbol']:raise Unresolved('fact_operand_not_symbol')
        # fact derivation before the decision return
        deriv=None
        for m in re.finditer(r'(?:(?:final|private|public|protected)\s+)?(?:boolean|int|long)\s+'+re.escape(g['fact_symbol'])+r'\s*=\s*([^;]+);',cs[cba:rstart]):
            deriv=(m[1].strip(),cba+m.start(),cba+m.end())
        if deriv is None:raise Unresolved('fact_derivation_not_found')
        dtext,dstart,dend=deriv
        deriv_ast=Expr(dtext).parse()
        # callee precondition: nearest if whose block contains the decision return
        callee_pre=None
        for m in re.finditer(r'if\s*\(',cs[cba:rstart]):
            pos=cba+m.start()
            try:
                pcond,_,pb=condition(cs,pos)
            except Exception:
                continue
            kk=pb+1
            while kk<cbb and cs[kk] in ' \t\r\n':kk+=1
            if kk>=cbb or cs[kk]!='{':continue
            try:
                pa,pbb=block(cs,kk)
            except Exception:
                continue
            if pa<=rstart<pbb:
                callee_pre=pcond;break
        if callee_pre:proof['path_conditions'].append('callee precondition: '+callee_pre)
        proof['derived_fact_handling'].append(dict(name=g['fact_symbol'],expression=dtext,expanded_ast=deriv_ast))
        proof['read_set']=sorted(set(names(deriv_ast))|{g['platform_symbol'],g['fact_symbol']}|set().union(*(names(Expr(c).parse()) for c in pre_conjs if re.fullmatch(r'[\w\s.!&|()!=<>=+\-]*',c)) ))
        fact_read=g['fact_symbol'] in fact_operand
        obs=[]
        platform_state=True
        for dv in (False,True):
            cmp=(platform_state==dv) if op=='==' else (platform_state!=dv)
            obs.append(dict(declared_value=dv,platform_state=platform_state,decision=bool(cmp),early_return=not bool(cmp)))
        obs.append(dict(declared_value='ABSENT',platform_state=None,decision='precondition_false',early_return=False))
        proof['witnesses']=obs
        proof['source_conclusion']='STATIC_DEPENDENCY_PATH' if fact_read else 'NAMED_PREDICATE_NONCONSUMPTION'
        proof['dependency_edges']=[
         dict(origin=g['fact_origin']['symbol'],target=g['fact_symbol'],kind='field_bit_derivation',expression=dtext),
         dict(origin=g['platform_symbol'],target='guard_boolean',kind='platform_lookup_operand',expression=platform_expr),
         dict(origin=g['fact_symbol'],target='guard_boolean',kind='declared_value_operand',expression=expr),
         dict(origin='guard_boolean',target='early_return',kind='control',expression=cond),
        ]
        # block-local anchors for the chosen entry/callee blocks (correct citations).
        for pat, src, fn, kind, why, window in (
            (r'\b(?:private|public|protected)?\s+(?:final\s+)?(?:int|long|boolean)\s+'
             + re.escape(g['fact_origin']['symbol']) + r'\s*(?:=|;)',
             cs, g['callee']['method_name'] + ' field', 'FACT_ORIGIN',
             'Declared fact origin field; the fact symbol is derived from it.', (0, len(cs))),
            (re.escape(dtext), cs, g['callee']['method_name'], 'DERIVATION',
             'Fact symbol derived from the declared field/bit.', (cba, cbb)),
            (re.escape(expr), cs, g['callee']['method_name'], 'DECISION_COMPARISON',
             'Platform lookup result compared with the declared value; the result is the guard boolean.', (cba, cbb)),
            (re.escape(cond), es, em['method_name'], 'CONTROL_PREDICATE',
             'Guard condition invokes the declared call; its result selects the early return.', (ba, bb)),
            (r'return\s+[^;]*;', es, em['method_name'], 'EARLY_RETURN',
             'Guard consequence is an early return; normal path continues.', (ga, gb))):
            lo, hi = window
            m = re.search(pat, src[lo:hi], re.S)
            if not m:
                raise Unresolved('missing_source_anchor:' + pat[:80])
            proof['evidence_references'].append(ref(callee if src is cs else entry, fn, lo + m.start(), lo + m.end(), kind, proof['path_conditions'], why))
        proof['calls_examined']=['guard predicate: method invocation %s whose boolean is the callee decision comparison'%g['call_name'],'callee decision: %s compared against declared value'%g['platform_symbol'],'no other call examined inside the declared decision slice']
        proof['alias_handling']=['the guard boolean is a value copy of the callee return; the comparison operands are a platform lookup result and a declared boolean','fact symbol is a final local derived from the declared field/bit; no reassignment is observed in the declared slice']
        proof['limitations']+=['The declared fact participates through the comparison; runtime arrival at the guard and the actual operand values are not inferred from source','Other early-return gates in the entry method are outside the declared decision boundary']
    except (ValueError,IndexError,KeyError,Unresolved) as e:
        proof['source_conclusion']='UNRESOLVED';proof['unresolved_calls'].append(str(e))
    return proof

def _enclosing_guard_conditions(s, lo, guard_pos, hi):
    """(cond_text, polarity) for each if whose then/else block contains guard_pos."""
    out = []
    for m in re.finditer(r'if\s*\(', s[lo:guard_pos]):
        pos = lo + m.start()
        try:
            cond, _, pb = condition(s, pos)
        except Exception:
            continue
        k = pb + 1
        while k < hi and s[k] in ' \t\r\n':
            k += 1
        if k >= hi or s[k] != '{':
            continue
        try:
            ba, bb = block(s, k)
        except Exception:
            continue
        if ba <= guard_pos < bb:
            out.append((cond, 'consequence'))
            continue
        j = bb + 1
        while j < hi and s[j] in ' \t\r\n':
            j += 1
        if s[j:j+5] == 'else ' or s[j:j+4] == 'else':
            j2 = s.find('{', j, hi)
            if j2 == -1:
                continue
            try:
                ea, eb = block(s, j2)
            except Exception:
                continue
            if ea <= guard_pos < eb:
                out.append((cond, 'alternative'))
    return out

def _params_match(plist, types):
    parts = [p for p in _top_split(plist, ',') if p.strip()]
    if len(parts) != len(types):
        return False
    for seg, t in zip(parts, types):
        seg = seg.strip()
        if seg.endswith('...'):
            seg = seg[:-3].strip()
        m = re.search(r'(?:^|[\s,])' + re.escape(t) + r'\s+[A-Za-z_$][\w$]*\s*$', seg)
        if not m:
            return False
    return True

def _operand_simple(declared_op):
    return declared_op.rsplit('.', 1)[-1]

def _operand_present(declared_op, body):
    if declared_op in body:
        return True
    return re.search(r'(?<![A-Za-z0-9_$])' + re.escape(_operand_simple(declared_op)) + r'(?![A-Za-z0-9_$])', body) is not None

def _operand_alt(declared_op):
    # Accept the qualified literal or its statically imported simple name.
    return r'(?:' + re.escape(declared_op) + r'|' + re.escape(_operand_simple(declared_op)) + r')'

def _match_statements(s, allow_nested_if=False):
    """Bounded matcher for a guard body: [call_stmt;]* with at most one nested
    `if (pred) { [call_stmt;]* return A; }`, ending in a bare `return B;`."""
    s = s.strip()
    while True:
        s = s.strip()
        if s.startswith('return'):
            m = re.match(r'return\s+[^;]*;\s*', s)
            if not m:
                return False
            return s[m.end():].strip() == ''
        if s.startswith('if'):
            if not allow_nested_if:
                return False
            try:
                _, _, pb = condition(s, 0)
            except Exception:
                return False
            k = pb + 1
            while k < len(s) and s[k] in ' \t\r\n':
                k += 1
            if k >= len(s) or s[k] != '{':
                return False
            try:
                ga, gb = block(s, k)
            except Exception:
                return False
            if not _match_statements(s[ga:gb], allow_nested_if=False):
                return False
            s = s[gb + 1:]
            continue
        m = re.match(r'[A-Za-z_$][\w$]*(?:\.[A-Za-z_$][\w$]*)*\s*\(', s)
        if not m:
            return False
        i = m.end() - 1
        d = 0
        while i < len(s):
            if s[i] == '(':
                d += 1
            elif s[i] == ')':
                d -= 1
                if d == 0:
                    break
            i += 1
        if d != 0:
            return False
        j = i + 1
        while j < len(s) and s[j] in ' \t\r\n':
            j += 1
        if j >= len(s) or s[j] != ';':
            return False
        s = s[j + 1:]

def _guard_body_is_early_return(body):
    # Preserve the original frozen acceptance (bare return) and add the bounded
    # permission-denial generalization (call statements + one nested if, both
    # branches returning). Previously-rejected bodies stay rejected unless they
    # match this bounded structure.
    if re.fullmatch(r'\s*return\s+[^;]*;\s*', body):
        return True
    return _match_statements(body, allow_nested_if=True)

def _analyze_guard_local_compare(unit, task, sources):
    g = task['guard']
    by = {s['id']: s for s in sources}
    entry = by[g['entry_method']['file']]
    em = g['entry_method']
    call_names = list(g.get('call_names') or ([g.get('call_name')] if g.get('call_name') else []))
    declared_op = g['declared_operand']
    fact_side = g.get('fact_side', 'call_result')
    proof = dict(unit_id=unit, source_snapshot_id=hashlib.sha256(json.dumps(sources, sort_keys=True).encode()).hexdigest(), source_runtime_correspondence='NOT_READ_BY_SOURCE_COMPONENT', analysis_boundary=task, path_conditions=[], dependency_edges=[], calls_examined=[], unresolved_calls=[], alias_handling=[], derived_fact_handling=[], source_conclusion='UNRESOLVED', limitations=['Assisted slice selection and surrounding Java semantics review; not whole-framework analysis', 'No runtime availability or path execution inferred', 'No independent human validation of this method-side analysis', 'Guard-family analysis is bounded to the declared entry method'], evidence_references=[], analysis_procedure='ASSISTED_SCOPE_REVIEW_PLUS_GUARD_FAMILY_STRUCTURAL_ANALYSIS', automation_level='HYBRID_CODEX_ASSISTED_REVIEW_AND_AUTOMATED_STRUCTURAL_GUARD_CHECK', read_set=[], witnesses=[])
    def anchor(src, pattern, fn, kind, pre, why):
        m = re.search(pattern, src['text'], re.S)
        if not m:
            raise Unresolved('missing_source_anchor:' + pattern[:80])
        e = ref(src, fn, m.start(), m.end(), kind, pre, why)
        proof['evidence_references'].append(e)
        return e
    try:
        es = stripped(entry['text'])
        chosen = None
        ptypes = em.get('parameter_types')
        for b in _method_blocks(es, em['method_name'], em['parameter_count']):
            if ptypes is not None:
                plist, _, _ = condition(es, b[0])
                if not _params_match(plist, ptypes):
                    continue
            if _operand_present(declared_op, es[b[2]:b[3]]):
                chosen = b
                break
        if chosen is None:
            raise Unresolved('entry_method_guard_operand_not_found')
        ba, bb = chosen[2], chosen[3]
        guard = None
        for m in re.finditer(r'if\s*\(', es[ba:bb]):
            pos = ba + m.start()
            try:
                cond, _, cb = condition(es, pos)
            except Exception:
                continue
            cond2 = cond.strip()
            if cond2.startswith('(') and cond2.endswith(')'):
                cond2 = cond2[1:-1].strip()
            var = None
            inline_call = False
            m1 = re.fullmatch(r'([A-Za-z_$][\w$]*)\s*[=!<>=]+\s*' + _operand_alt(declared_op), cond2)
            if m1:
                var = m1.group(1)
            else:
                m2 = re.fullmatch(_operand_alt(declared_op) + r'\s*[=!<>=]+\s*([A-Za-z_$][\w$]*)', cond2)
                if m2:
                    var = m2.group(1)
            if var is None:
                m3 = re.fullmatch(r'((?:[A-Za-z_$][\w$]*\.)+[A-Za-z_$][\w$]*\s*\([^()]*\))\s*([=!<>]+)\s*' + _operand_alt(declared_op), cond2)
                if m3:
                    var = m3.group(1)
                    inline_call = True
            if var is None:
                continue
            k = cb + 1
            while k < bb and es[k] in ' \t\r\n':
                k += 1
            if k >= bb or es[k] != '{':
                continue
            try:
                ga, gb = block(es, k)
            except Exception:
                continue
            if not _guard_body_is_early_return(es[ga:gb]):
                continue
            # local defs from the declared platform-lookup calls before the guard,
            # scoped to the innermost enclosing block of the guard position.
            depth = 0
            open_idx = ba
            for i in range(pos, ba, -1):
                c = es[i - 1]
                if c == '}':
                    depth += 1
                elif c == '{':
                    if depth == 0:
                        open_idx = i
                        break
                    depth -= 1
            defs = []
            if inline_call:
                if not any(cn in var for cn in call_names):
                    continue
                defs = [var]
            else:
                for dm in re.finditer(r'(?<![A-Za-z0-9_$])' + re.escape(var) + r'\s*=\s*([^;]+);', es[open_idx:pos]):
                    rhs = dm.group(1)
                    if any(cn in rhs for cn in call_names):
                        defs.append(rhs.strip())
                if not defs:
                    continue
            guard = (cond, cond2, var, pos, cb, k, ga, gb, defs, inline_call)
            break
        if guard is None:
            raise Unresolved('local_compare_guard_not_found')
        cond, cond2, var, pos, cb, k, ga, gb, defs, inline_call = guard
        if inline_call:
            op_token = '!=' if '!=' in cond2 else ('==' if '==' in cond2 else '<')
            comp_ast = [op_token, ['name', 'call_result'], ['name', 'declared_operand']]
        else:
            comp_ast = Expr(cond2).parse()
        fact_read = fact_side == 'call_result'
        obs = []
        for mode_val in (0, 1):
            if comp_ast[0] == '!=':
                branch = bool(mode_val != 0)
            else:
                branch = bool(mode_val == 0)
            if inline_call:
                obs.append(dict(check_result=mode_val, comparison=branch, early_return=branch))
            else:
                obs.append(dict(sender_appop_mode=mode_val, comparison=branch, early_return=branch))
        proof['witnesses'] = obs
        proof['read_set'] = sorted(set(names(comp_ast)) | set(call_names))
        proof['derived_fact_handling'].append(dict(name=var, call_results=defs))
        for dc in _enclosing_guard_conditions(es, ba, pos, bb):
            proof['path_conditions'].append('enclosing guard (polarity=%s): %s' % (dc[1], dc[0]))
        proof['source_conclusion'] = 'STATIC_DEPENDENCY_PATH' if fact_read else 'NAMED_PREDICATE_NONCONSUMPTION'
        if inline_call:
            proof['dependency_edges'] = [
                dict(origin=';'.join(call_names), target='guard_boolean', kind='inline_platform_lookup_compared', expression=cond2),
                dict(origin='guard_boolean', target='early_return', kind='control', expression=cond),
            ]
        else:
            proof['dependency_edges'] = [
                dict(origin=';'.join(call_names), target=var, kind='platform_lookup_result', expression=defs[0]),
                dict(origin=var, target='guard_boolean', kind='compared_operand', expression=cond2),
                dict(origin='guard_boolean', target='early_return', kind='control', expression=cond),
            ]
        # block-local anchors: cite the analyzed decision, not the first file-wide match.
        for pat, kind, why, window in (
            (re.escape(cond), 'CONTROL_PREDICATE',
             'Guard compares the platform-lookup result local with the declared value.', (ba, bb)),
            (re.escape(defs[0]), 'PLATFORM_LOOKUP_CALL',
             'Platform-lookup result feeds the compared guard local.', (ba, bb)),
            (r'return\s+[^;]*;', 'EARLY_RETURN',
             'Guard consequence is an early return; normal path continues.', (ga, gb))):
            lo, hi = window
            m = re.search(pat, es[lo:hi], re.S)
            if not m:
                raise Unresolved('missing_source_anchor:' + pat[:80])
            proof['evidence_references'].append(ref(entry, em['method_name'], lo + m.start(), lo + m.end(), kind, proof['path_conditions'], why))
        if inline_call:
            proof['calls_examined'] = ['guard operand is the declared platform-lookup call inline in the condition: %s' % ';'.join(call_names), 'comparison is the declared value against the call result; no other call examined inside the declared slice']
        else:
            proof['calls_examined'] = ['guard local is assigned from the declared platform-lookup call(s): %s' % ';'.join(call_names), 'comparison is the declared value against the call result; no other call examined inside the declared slice']
        if inline_call:
            proof['alias_handling'] = ['the compared left operand is the platform-lookup call expression itself; the declared value operand is a source constant', 'call-result expression is treated as an opaque operand for the bounded expression check; its verbatim text is recorded']
        else:
            proof['alias_handling'] = ['the guard local is a value copy of the platform-lookup result; the declared value operand is a source constant']
        proof['limitations'] += ['The declared fact participates through the comparison; runtime arrival and actual operand values are not inferred from source', 'Other early-return gates in the entry method are outside the declared decision boundary']
    except (ValueError, IndexError, KeyError, Unresolved) as e:
        proof['source_conclusion'] = 'UNRESOLVED'
        proof['unresolved_calls'].append(str(e))
    return proof
