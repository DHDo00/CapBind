"""Integrated bounded native analyses and source proof component; hybrid assisted procedure.
Runs inside minimal bwrap mount namespace. Reads JSON only from stdin.
"""
import collections,hashlib,json,re,sys
from source_reasoner import analyze_source,source_check
TOP={'M1':{'unit','method','sources'},'M2':{'unit','method','executions'},'M3':{'unit','method','sources','contract','runs'},'M4':{'unit','method','sources','contract','runs','executions'},'A1':{'unit','method','observations','pairs'},'A2':{'unit','method','sources','cells'},'A3':{'unit','method','sources','executions'},'A4':{'unit','method','sources','contract','runs'}}
for m in ('M1','M3','M4','A2','A3','A4'):TOP[m].add('task')
TOP['M4'].add('correspondence')
OBS_FIELDS={'flags_mask','flags_values','pending_intent_flags','immutable','has_fill_in_intent','retained_fill_in_flags','base_action_digest','fill_in_action_digest','merge_executed','changes','post_merge_action_digest','canceled','cancel_reason','key_flags','submitted_mask','submitted_value','mask','value','flags','final_action','final_component','call','record','action','preflight','receiver_uid','receiver_package','receiver_class','receiver_target_sdk','calling_uid','real_calling_uid','options_present','min_sdk','max_sdk','required_permissions','permission','perm','reason','compat','compat_change_id','update_current_bit','replace_extras_called','all_intents_reassigned'}
ALIASES={'flags_values','submitted_value','value','retained_fill_in_flags','pending_intent_flags','key_flags'}
CONTROL={'immutable','has_fill_in_intent','base_action','fill_in_action','flags_mask','flags_values','target_component','mask','request_code','compat','compat_change_id','required_permission'}
KINDS={'SEND','PRE','POST','HANDOFF','ADMISSION_PRE','ADMISSION_PASS','FLAG_GATE_PRE','FLAG_SKIP_POST','ENTRY','SDK_CONTINUE','SDK_REJECT','PERMISSION','FINAL'}
def exact(obj,keys):
 if not isinstance(obj,dict) or set(obj)!=set(keys):raise ValueError('schema_key_set')
def subset(obj,keys):
 if not isinstance(obj,dict) or not set(obj)<=set(keys):raise ValueError('schema_unknown_field')
def scalar(v):
 if v is not None and not isinstance(v,(str,int,bool)):raise ValueError('nested_payload')
 if isinstance(v,str) and (len(v)>180 or re.search(r'[/\\]|P2O|BOOT[12]-|expected|PASS|FAIL|Bound|Unassigned|FINAL_STATUS',v,re.I)):
  # Android components are public endpoints, not filesystem paths.
  if not re.fullmatch(r'org\.capbind\.creator/\.TargetReceiver|org\.capbind\.bcast\.(creator|sender|receiver)/org\.capbind\.bcast\.Lab\$Target',v):raise ValueError('text_or_path_leak')
def identifier(v):
 if not isinstance(v,str) or not re.fullmatch('[0-9a-f]{20}',v):raise ValueError('identifier_leak')
def external_fields(r):
 for e in r['terminal']:subset(e,{'result'});[scalar(x) for x in e.values()]
 for e in r['receipt']:subset(e,{'final_action','final_component','raw_flags'});[scalar(x) for x in e.values()]
def validate(v):
 m=v.get('method')
 allowed=set(TOP.get(m,set()))
 guard_query=isinstance(v.get('task'),dict) and v['task'].get('boundary_selector')=='early_return_guard'
 record_update_query=isinstance(v.get('task'),dict) and v['task'].get('boundary_selector')=='record_update'
 if guard_query and 'declaration' in v:allowed|={'declaration'}
 exact(v,allowed)
 if guard_query and 'declaration' in v:
  for op in v['declaration'].get('decision_operands',[]):
   if set(op)!={'name','channel'} or not isinstance(op['name'],str) or not isinstance(op['channel'],str):raise ValueError('operand_declaration')
 if v['unit'] not in ('U01','U02') and not guard_query and not record_update_query:raise ValueError('unknown_unit')
 if (guard_query or record_update_query) and not isinstance(v.get('unit'),str):raise ValueError('unknown_unit')
 if 'sources' in v:
  source_check(v['task'],v['sources'])
  if v['task'].get('boundary_selector')=='early_return_guard':
   g=v['task']['guard']
   ids2=[x['id'] for x in v['sources']]
   if g['entry_method']['file'] not in ids2:raise ValueError('guard_source_ref')
   if g.get('callee') and g['callee']['file'] not in ids2:raise ValueError('guard_source_ref')
 if 'correspondence' in v:
  c=v['correspondence'];exact(c,{'status','source_hashes','grade','artifact_sha256'})
  if c['status'] not in ('FILE_SCOPE_LINKED','UNRESOLVED') or c['grade'] not in ('RECORDED_BUILD_SOURCE_AND_TWO_BOOT_IDENTITY_CHAIN','LOCAL_FILE_BUILD_JAR_AND_TWO_BOOT_HASH_CHAIN_FULL_REVISION_UNKNOWN'):raise ValueError('correspondence_domain')
  exact(c['source_hashes'],{'S01','S02','S03','S04'})
  for h in [c['artifact_sha256'],*c['source_hashes'].values()]:
   if not isinstance(h,str) or not re.fullmatch('[0-9a-f]{64}',h):raise ValueError('correspondence_hash')
 for r in v.get('executions',[]):
  keys={'id','boot','pair','position','fact','controls','terminal','receipt'}
  if m=='M4':keys|={'internal_id','app_offsets','next_send_offset'}
  exact(r,keys);subset(r['controls'],CONTROL);[scalar(x) for x in r['controls'].values()];external_fields(r)
  for k in ('id','boot','pair'):
   if not re.fullmatch('[0-9a-f]{20}',r[k]):raise ValueError('identifier_leak')
  if type(r['fact'])!=int or r['position'] not in (1,2):raise ValueError('intervention_type')
  if m=='M4':
   identifier(r['internal_id'])
   if not isinstance(r['app_offsets'],list) or any(type(x)!=int for x in r['app_offsets']):raise ValueError('offset_type')
   if r['next_send_offset'] is not None and type(r['next_send_offset'])!=int:raise ValueError('offset_type')
 if 'contract' in v:
  if guard_query:
   if not isinstance(v['contract'],list) or not v['contract'] or any(k not in KINDS for k in v['contract']):raise ValueError('contract_kind')
  elif record_update_query:
   if v['contract']!=['ENTRY','POST']:raise ValueError('contract_kind')
  elif v['contract'] not in [['SEND','PRE','POST','HANDOFF'],['SEND','ADMISSION_PRE','ADMISSION_PASS','FLAG_GATE_PRE','FLAG_SKIP_POST','HANDOFF']]:raise ValueError('contract_kind')
 guard_run_fields=set()
 if guard_query:
  for op in (v.get('declaration') or {}).get('decision_operands',[]):
   parts=op['channel'].split('.',1)
   if len(parts)==2:guard_run_fields.add(parts[1])
 for r in v.get('runs',[]):
  exact(r,{'id','boot','events'})
  for k in ('id','boot'):
   if not re.fullmatch('[0-9a-f]{20}',r[k]):raise ValueError('identifier_leak')
  for e in r['events']:
   exact(e,{'kind','order','process','thread','values'})
   if e['kind'] not in KINDS or type(e['order'])!=int:raise ValueError('event_schema')
   for k in ('process','thread'):
    if not re.fullmatch('[0-9a-f]{20}',e[k]):raise ValueError('identity_schema')
   subset(e['values'],(OBS_FIELDS if m=='M4' else OBS_FIELDS-ALIASES)|guard_run_fields)
   for kk,val in e['values'].items():
    if guard_query and kk=='reason' and isinstance(val,str) and len(val)<=512:continue
    scalar(val)
 for r in v.get('observations',[]):
  exact(r,{'id','boot','scalars'});identifier(r['id']);identifier(r['boot'])
  for x in r['scalars']:
   if type(x) not in (int,bool):raise ValueError('a1_stage_text')
 for r in v.get('pairs',[]):
  exact(r,{'pair','fact','terminal','receipt'});identifier(r['pair']);external_fields(r)
  if type(r['fact'])!=int:raise ValueError('fact_type')
 for r in v.get('cells',[]):
  exact(r,{'kind','field','value'})
  if r['kind'] not in KINDS|{'RECEIPT'} or r['field'] not in OBS_FIELDS|{'event','raw_flags'}:raise ValueError('a2_field')
  scalar(r['value'])
def canon(x):return json.dumps(x,sort_keys=True,separators=(',',':'))
def pairs(execs,local=None):
 groups=collections.defaultdict(list)
 for e in execs:groups[e['pair']].append(e)
 out=dict(total=len(groups),valid=0,invalid=0,differential=0,controls=0,external_changed=0,external_unchanged=0,local_changed=0,local_unchanged=0,order_up=0,order_down=0)
 for pp in groups.values():
  if len(pp)!=2:out['invalid']+=1;continue
  pp=sorted(pp,key=lambda r:r['position']);a,b=pp
  if {a['position'],b['position']}!={1,2} or a['controls']!=b['controls'] or any(len(r['terminal'])!=1 or len(r['receipt'])!=1 for r in pp):out['invalid']+=1;continue
  out['valid']+=1
  if a['fact']==b['fact']:out['controls']+=1;continue
  out['differential']+=1;out['order_up' if a['fact']<b['fact'] else 'order_down']+=1
  changed=(a['terminal'],a['receipt'])!=(b['terminal'],b['receipt'])
  out['external_changed' if changed else 'external_unchanged']+=1
  if local is not None and a.get('internal_id') in local and b.get('internal_id') in local:
   changed=local[a['internal_id']]!=local[b['internal_id']]
   out['local_changed' if changed else 'local_unchanged']+=1
 return out

def analyze(v):
 try:validate(v)
 except (ValueError,KeyError,TypeError) as e:return dict(status='INVALID_INPUT',relation='',reason=str(e),native={},execution_results=[])
 m=v['method'];native={};results=[];local={}
 source=None
 if 'sources' in v:
  source=analyze_source(v['unit'],v['task'],v['sources']);native['source_evidence']=source
 if m=='M1':
  dep=source['source_conclusion']=='STATIC_DEPENDENCY_PATH'
  return dict(status='ASSIGNED' if dep else 'UNRESOLVED',relation='B' if dep else '',reason='STATIC_SOURCE_SCOPE_ONLY; no observed execution claim' if dep else source['source_conclusion']+'; source alone cannot establish runtime fact availability',native=native,execution_results=[])
 if source is not None and source.get('analysis_boundary',{}).get('boundary_selector')=='early_return_guard':
  return analyze_guard_joint(v,source,native,results,local)
 if source is not None and source.get('analysis_boundary',{}).get('boundary_selector')=='record_update':
  return analyze_record_update_joint(v,source,native,results,local)
 for r in v.get('runs',[]):
  es=sorted(r['events'],key=lambda e:e['order']);why=[]
  if [e['kind'] for e in es]!=v['contract']:why.append('missing_duplicate_or_unexpected_event')
  if len({e['process'] for e in es})!=1 or len({e['thread'] for e in es})!=1:why.append('process_thread_mismatch')
  if len({e['order'] for e in es})!=len(es):why.append('ambiguous_transport_order')
  values={e['kind']:e['values'] for e in es}
  if 'POST' in values:
   post=values['POST'];local[r['id']]={k:post.get(k) for k in ['merge_executed','changes','post_merge_action_digest']}
  elif 'FLAG_SKIP_POST' in values:
   post=values['FLAG_SKIP_POST'];local[r['id']]={k:post.get(k) for k in ['flags','immutable']}
  if m=='M4':
   ext=[x for x in v['executions'] if x['internal_id']==r['id']]
   if len(ext)!=1:why.append('execution_join')
   else:
    ext=ext[0];fact=ext['fact']
    if 'PRE' in values:
     if values['PRE'].get('retained_fill_in_flags')!=fact or values.get('POST',{}).get('retained_fill_in_flags')!=fact:why.append('fact_visibility_or_request_mismatch')
    elif 'FLAG_GATE_PRE' in values:
     for kind in ['FLAG_GATE_PRE','FLAG_SKIP_POST']:
      if values.get(kind,{}).get('value')!=fact or values.get(kind,{}).get('submitted_value')!=fact:why.append('fact_visibility_or_request_mismatch')
    else:why.append('no_local_fact_probe')
    if len(ext['app_offsets'])!=2 or not es or min(ext['app_offsets'])<=es[-1]['order']:why.append('app_before_handoff_or_missing')
    if ext['next_send_offset'] is not None and max(ext['app_offsets'])>=ext['next_send_offset']:why.append('serial_bridge_violated')
    if len(ext['terminal'])!=1 or len(ext['receipt'])!=1:why.append('app_cardinality')
  results.append(dict(execution_id=r['id'],boot=r['boot'],gate='REJECT' if why else 'ACCEPT',reason=';'.join(sorted(set(why))) or 'scoped_event_contract_complete'))
 if 'runs' in v:
  native['internal']={'executions':len(results),'accepted':sum(r['gate']=='ACCEPT' for r in results),'rejected':sum(r['gate']=='REJECT' for r in results),'local_state_variants':len({canon(x) for x in local.values()})}
 if 'executions' in v:
  native['pairs']=pairs(v['executions'],local if m=='M4' else None)
  native['by_boot']={b:pairs([r for r in v['executions'] if r['boot']==b],local if m=='M4' else None) for b in sorted({r['boot'] for r in v['executions']})}
  if m in ('M2','A3'):
   for r in v['executions']:
    ok=len(r['terminal'])==len(r['receipt'])==1
    results.append(dict(execution_id=r['id'],boot=r['boot'],gate='ACCEPT' if ok else 'REJECT',reason='app_only_terminal_receipt_cardinality' if ok else 'app_evidence_incomplete'))
 if m=='A1':native['unstaged']={'executions':len(v['observations']),'numeric_value_occurrences':sum(len(r['scalars']) for r in v['observations']),'endpoint_variants':len({canon(r['receipt']) for r in v['pairs']})}
 if m=='A2':native['unlinked_histogram']={str(k):n for k,n in sorted(collections.Counter(canon(r) for r in v['cells']).items())}
 # Same source component for every permitted source view; no imported source verdict.
 if m=='M4':
  c=v['correspondence'];corresponds=c['status']=='FILE_SCOPE_LINKED' and all(hashlib.sha256(s['text'].encode()).hexdigest()==c['source_hashes'][s['id']] for s in v['sources'])
  native['source_runtime_link']={'status':'FILE_SCOPE_LINKED' if corresponds else 'UNRESOLVED','grade':c['grade']}
  ps=native['pairs'];boots=native['by_boot']
  gates=bool(results) and all(x['gate']=='ACCEPT' for x in results)
  paired=ps['differential']>0 and ps['invalid']==0 and len(boots)==2 and all(p['order_up']==p['order_down'] and p['differential']>0 for p in boots.values())
  dep=source['source_conclusion']=='STATIC_DEPENDENCY_PATH'
  nonuse=source['source_conclusion']=='NAMED_PREDICATE_NONCONSUMPTION'
  local_ok=False
  if dep:
   local_ok=ps['local_changed']==ps['differential']
   # Runtime paths must instantiate the static source premises, not only differ.
   for ext in v['executions']:
    rs=[r for r in v['runs'] if r['id']==ext['internal_id']]
    if len(rs)!=1:local_ok=False;continue
    es={e['kind']:e['values'] for e in rs[0]['events']};pre=es.get('PRE',{});post=es.get('POST',{})
    controls=ext['controls']
    if pre.get('immutable') is not (controls.get('immutable')=='true') or pre.get('has_fill_in_intent') is not (controls.get('has_fill_in_intent')=='true'):local_ok=False
    if pre.get('immutable') is False and pre.get('has_fill_in_intent') is True:
     if pre.get('base_action_digest')==pre.get('fill_in_action_digest') or post.get('merge_executed') is not True:local_ok=False
     wanted=pre.get('fill_in_action_digest') if ext['fact']&1 else pre.get('base_action_digest')
     if post.get('post_merge_action_digest')!=wanted or post.get('changes') not in (0,1) or post.get('changes')!=(ext['fact']&1):local_ok=False
  if nonuse:
   local_ok=ps['local_unchanged']==ps['differential']
   for r in v['runs']:
    es={e['kind']:e['values'] for e in r['events']};pre=es.get('FLAG_GATE_PRE',{});post=es.get('FLAG_SKIP_POST',{})
    if pre.get('immutable') is not True or post.get('immutable') is not True or pre.get('flags')!=post.get('flags'):local_ok=False
  native['integration_gates']=dict(source_runtime_correspondence=corresponds,event_subset_closed=gates,pair_controls_and_boot_balance=paired,source_scope_instantiated=local_ok,source_conclusion=source['source_conclusion'])
  closed=corresponds and gates and paired and local_ok and (dep or nonuse)
  return dict(status='ASSIGNED' if closed else 'UNRESOLVED',relation=('B' if dep else 'O') if closed else '',reason='FILE_HASH_BOUND_NAMED_DECISION_ONLY; assisted source proof + recomputed runtime/pairs; independent review pending' if closed else 'source/runtime/pair conjunction incomplete; see integration_gates',native=native,execution_results=results)
 reason={'M2':'external behavior only; no named predicate proof','M3':'source analysis plus unpaired local observations; controlled dependence/negative control absent','A1':'stage and all source-derived proofs erased before inference; joint-mask scope','A2':'static conclusion retained natively; execution associations absent','A3':'static conclusion retained natively; direct local observation absent','A4':'source analysis plus unpaired observations; intervention evidence absent'}[m]
 return dict(status='UNRESOLVED',relation='',reason=reason,native=native,execution_results=results)

def analyze_guard_joint(v,source,native,results,local):
 c=v['correspondence']
 corresponds=c['status']=='FILE_SCOPE_LINKED' and all(hashlib.sha256(src['text'].encode()).hexdigest()==c['source_hashes'][src['id']] for src in v['sources'])
 native['source_runtime_link']={'status':'FILE_SCOPE_LINKED' if corresponds else 'UNRESOLVED','grade':c['grade']}
 runs_by_id={}
 for r in v.get('runs',[]):
  es=sorted(r['events'],key=lambda e:e['order']);why=[]
  if len({e['order'] for e in es})!=len(es):why.append('ambiguous_transport_order')
  kinds=[e['kind'] for e in es]
  finals=[e for e in es if e['kind']=='FINAL']
  if not finals:why.append('no_final')
  elif not (kinds[0]=='ENTRY' and kinds[-1]=='FINAL'):why.append('chain_endpoints')
  else:
   # one or two passes of the declared contract; each pass (call) is closed in
   # one pid/tid; the platform reason is only carried by the final event of the
   # last pass.
   seq=v['contract'];L=len(seq);okchain=True
   single_pass=(v.get('declaration') or {}).get('chain_rule')=='single_pass'
   if single_pass:
    if len(es)!=L:okchain=False
   else:
    if len(es) not in (L, 2*L):okchain=False
    if finals[-1]['values'].get('reason') is None and len(es)!=2*L:okchain=False
    if finals[-1]['values'].get('reason') is not None and len(es)!=L:okchain=False
   npass=len(es)//L
   for passn in range(npass):
    seg=es[passn*L:(passn+1)*L]
    if [e['kind'] for e in seg]!=seq:okchain=False;break
    if len({e['process'] for e in seg})!=1 or len({e['thread'] for e in seg})!=1:okchain=False;break
    if seg[0]['values'].get('preflight') is not (passn==0):okchain=False;break
    if seq[-1]=='FINAL' and seg[-1]['values'].get('reason') is not None and passn+1!=npass:okchain=False;break
   if not okchain:why.append('guard_chain_shape')
  branch='early_return' if finals and finals[-1]['values'].get('reason') is not None else 'continue'
  local[r['id']]=dict(branch=branch,final_reason_null=bool(finals) and finals[-1]['values'].get('reason') is None,options_present=es[0]['values'].get('options_present') if es else None)
  runs_by_id[r['id']]=es
  results.append(dict(execution_id=r['id'],boot=r['boot'],gate='ACCEPT' if not why else 'REJECT',reason=';'.join(sorted(set(why))) or 'guard_chain_closed'))
 native['internal']=dict(executions=len(results),accepted=sum(x['gate']=='ACCEPT' for x in results),rejected=sum(x['gate']=='REJECT' for x in results),local_state_variants=len({canon(x) for x in local.values()}))
 ps=pairs(v['executions'],local)
 native['pairs']=ps
 native['by_boot']={b:pairs([r for r in v['executions'] if r['boot']==b],local) for b in sorted({r['boot'] for r in v['executions']})}
 gates=bool(results) and all(x['gate']=='ACCEPT' for x in results)
 paired=ps['differential']>0 and ps['invalid']==0 and len(native['by_boot'])==2 and all(p['order_up']==p['order_down'] and p['differential']>0 for p in native['by_boot'].values())
 dep=source['source_conclusion']=='STATIC_DEPENDENCY_PATH'
 nonuse=source['source_conclusion']=='NAMED_PREDICATE_NONCONSUMPTION'
 local_ok=ps['local_changed']==ps['differential'] and ps['local_unchanged']==0 if dep else (ps['local_unchanged']==ps['differential'] if nonuse else False)
 for ext in v['executions']:
  rs=[r for r in v['runs'] if r['id']==ext['internal_id']]
  if len(rs)!=1:local_ok=False;continue
  branch=local[ext['internal_id']]['branch']
  want='early_return' if ext['fact']&1 else 'continue'
  if branch!=want:local_ok=False
 operands=(v.get('declaration') or {}).get('decision_operands') or []
 missing=[]
 for op in operands:
  kind,field=(op['channel'].split('.',1)+[None])[:2]
  ok=True
  for r in v['runs']:
   es={e['kind']:e['values'] for e in r['events']}
   if field not in es.get(kind,{}):ok=False;break
  if not ok:missing.append(op['name'])
 operands_complete=not missing
 native['integration_gates']=dict(source_runtime_correspondence=corresponds,event_chains_closed=gates,pair_controls_and_boot_balance=paired,source_scope_instantiated=local_ok,decision_operands_recorded=operands_complete,missing_decision_operands=missing,source_conclusion=source['source_conclusion'])
 closed=corresponds and gates and paired and local_ok and operands_complete and (dep or nonuse)
 if closed:
  return dict(status='ASSIGNED',relation='B' if dep else 'O',reason='FILE_HASH_BOUND_NAMED_DECISION_ONLY; assisted guard-family source proof + recomputed runtime/pairs; independent review pending',native=native,execution_results=results)
 gaps=[]
 if not corresponds:gaps.append('source_runtime_correspondence_unresolved')
 if not gates:gaps.append('event_chain_not_closed')
 if not paired:gaps.append('pair_controls_or_boot_balance_incomplete')
 if not local_ok:gaps.append('source_scope_not_instantiated_by_local_branches')
 if missing:gaps.append('decision_operands_not_recorded:'+','.join(missing))
 if not (dep or nonuse):gaps.append('source_conclusion:'+source['source_conclusion'])
 return dict(status='UNRESOLVED',relation='',reason=';'.join(gaps) or 'guard_joint_incomplete',native=native,execution_results=results)

def analyze_record_update_joint(v,source,native,results,local):
 c=v['correspondence']
 corresponds=c['status']=='FILE_SCOPE_LINKED' and all(hashlib.sha256(src['text'].encode()).hexdigest()==c['source_hashes'][src['id']] for src in v['sources'])
 native['source_runtime_link']={'status':'FILE_SCOPE_LINKED' if corresponds else 'UNRESOLVED','grade':c['grade']}
 for r in v.get('runs',[]):
  es=sorted(r['events'],key=lambda e:e['order']);why=[]
  if [e['kind'] for e in es]!=v['contract']:why.append('missing_duplicate_or_unexpected_event')
  if len({e['process'] for e in es})!=1 or len({e['thread'] for e in es})!=1:why.append('process_thread_mismatch')
  if len({e['order'] for e in es})!=len(es):why.append('ambiguous_transport_order')
  vals={e['kind']:e['values'] for e in es}
  if 'ENTRY' not in vals or 'update_current_bit' not in vals.get('ENTRY',{}):why.append('update_bit_missing')
  if 'POST' not in vals or not {'replace_extras_called','all_intents_reassigned'}<=set(vals.get('POST',{})):why.append('post_fields_missing')
  local[r['id']]=dict(update=vals.get('ENTRY',{}).get('update_current_bit'),replace=vals.get('POST',{}).get('replace_extras_called'),reassigned=vals.get('POST',{}).get('all_intents_reassigned'))
  results.append(dict(execution_id=r['id'],boot=r['boot'],gate='ACCEPT' if not why else 'REJECT',reason=';'.join(sorted(set(why))) or 'record_update_chain_closed'))
 native['internal']=dict(executions=len(results),accepted=sum(x['gate']=='ACCEPT' for x in results),rejected=sum(x['gate']=='REJECT' for x in results),local_state_variants=len({canon(x) for x in local.values()}))
 ps=pairs(v['executions'],local)
 native['pairs']=ps
 native['by_boot']={b:pairs([r for r in v['executions'] if r['boot']==b],local) for b in sorted({r['boot'] for r in v['executions']})}
 gates=bool(results) and all(x['gate']=='ACCEPT' for x in results)
 paired=ps['differential']>0 and ps['invalid']==0 and len(native['by_boot'])==2 and all(p['order_up']==p['order_down'] and p['differential']>0 for p in native['by_boot'].values())
 dep=source['source_conclusion']=='STATIC_DEPENDENCY_PATH'
 fact_ok=True
 for ext in v['executions']:
  if ext['internal_id'] not in local or bool(local[ext['internal_id']]['update'])!=(ext['fact']==1):fact_ok=False
 local_ok=(ps['local_changed']==ps['differential'] and ps['local_unchanged']==0 and fact_ok) if dep else False
 operands_complete=True
 for r in v['runs']:
  vals={e['kind']:e['values'] for e in r['events']}
  if 'ENTRY' not in vals or 'update_current_bit' not in vals['ENTRY']:operands_complete=False
  if 'POST' not in vals or not {'replace_extras_called','all_intents_reassigned'}<=set(vals['POST']):operands_complete=False
 native['integration_gates']=dict(source_runtime_correspondence=corresponds,event_chains_closed=gates,pair_controls_and_boot_balance=paired,source_scope_instantiated=local_ok,decision_operands_recorded=operands_complete,missing_decision_operands=[],source_conclusion=source['source_conclusion'])
 closed=corresponds and gates and paired and local_ok and operands_complete and dep
 if closed:
  return dict(status='ASSIGNED',relation='B',reason='FILE_HASH_BOUND_NAMED_DECISION_ONLY; assisted record-update source proof + recomputed runtime/pairs; independent review pending',native=native,execution_results=results)
 gaps=[]
 if not corresponds:gaps.append('source_runtime_correspondence_unresolved')
 if not gates:gaps.append('event_chain_not_closed')
 if not paired:gaps.append('pair_controls_or_boot_balance_incomplete')
 if not local_ok:gaps.append('source_scope_not_instantiated_by_local_branches')
 if not operands_complete:gaps.append('decision_operands_not_recorded')
 if not dep:gaps.append('source_conclusion:'+source['source_conclusion'])
 return dict(status='UNRESOLVED',relation='',reason=';'.join(gaps) or 'record_update_joint_incomplete',native=native,execution_results=results)

if __name__=='__main__':
 try:print(json.dumps(analyze(json.load(sys.stdin)),sort_keys=True))
 except Exception as e:print(json.dumps({'status':'INVALID_INPUT','relation':'','reason':type(e).__name__+':'+str(e),'native':{},'execution_results':[]}))
