"""Sequence evidence cannot be assembled by mixing different observations."""
from copy import deepcopy
import pytest
from fxapk.core.closure import evaluate_capture_quality


def row(n, **quality):
    return {'kind': 'pcap' if n == 1 else 'probe', 'status': 'done',
            'artifact_verified': True, 'merge_status': 'done',
            'runtime_report_sha256': str(n) * 64, 'identity_which': 'original',
            'sample_sha256':'a'*64, 'original_sample_sha256':'a'*64,
            'runtime_variant': 'original-runtime', 'package_matches': True,
            'quality_after_merge': quality}


def complete(n):
    return row(n, business_candidate_count=1, target_attributed_count=1,
               bidirectional_target_count=1)


@pytest.mark.parametrize('reverse', [False, True])
def test_later_empty_round_cannot_erase_earlier_proof_or_hide_gap(reverse):
    rows = [complete(1), row(2)]
    if reverse:
        rows.reverse()
    before = deepcopy(rows)
    result = evaluate_capture_quality({'sequence_rounds': rows})
    assert result['dynamic_status'] == 'partial'
    assert result['sequence_business_evidence_status'] == 'complete'
    assert len(result['proof_round_refs']) == len(result['incomplete_round_refs']) == 1
    assert rows == before
    assert evaluate_capture_quality(result)['dynamic_status'] == 'partial'


def test_different_rounds_never_supply_composite_bidirectional_proof():
    rows = [row(1, business_candidate_count=1, target_attributed_count=1),
            row(2, business_candidate_count=1, bidirectional_business_count=1)]
    result = evaluate_capture_quality({'sequence_rounds': rows})
    assert result['dynamic_status'] == 'partial'
    assert result['proof_round_refs'] == []
    assert result['bidirectional_target_count'] == 0


@pytest.mark.parametrize('field,value', [('identity_which', 'unknown'),
    ('artifact_verified', False),
    ('package_matches', False), ('merge_status', 'error')])
def test_unsafe_round_cannot_supply_complete_proof(field, value):
    item = complete(1)
    item[field] = value
    result = evaluate_capture_quality({'sequence_rounds': [item]})
    assert result['dynamic_status'] != 'complete'
    assert result['proof_round_refs'] == []


def test_modified_runtime_round_default_unlocked_and_strict_capped():
    item = complete(1)
    item['runtime_variant'] = 'modified-runtime'
    unlocked = evaluate_capture_quality({'sequence_rounds': [item]})
    assert unlocked['dynamic_status'] == 'complete'
    assert unlocked['runtime_variant'] == 'modified-runtime'
    assert unlocked['proof_round_refs'] == ['round-1']

    strict = evaluate_capture_quality({'sequence_rounds': [item]}, strict_unmodified_closure=True)
    assert strict['dynamic_status'] != 'complete'
    assert strict['runtime_variant'] == 'modified-runtime'
    assert strict['proof_round_refs'] == []

    # Bypass round (4th round) can independently close after empty baseline + probe rounds.
    bypass = complete(4)
    bypass.update(kind='bypass', runtime_variant='modified-runtime', identity_which='wrapper')
    rows = [row(1), row(2), {'kind': 'targeted', 'status': 'skipped', 'reason': 'unpacked_evidence_or_supported_targeted_hook_missing'}, bypass]
    seq_res = evaluate_capture_quality({'sequence_rounds': rows})
    assert seq_res['dynamic_status'] == 'complete'
    assert seq_res['runtime_variant'] == 'modified-runtime'
    assert seq_res['proof_round_refs'] == ['round-4']
    assert 'round-1' in seq_res['incomplete_round_refs']

    # Unknown APK identity ALWAYS blocks complete even in default mode.
    unknown_bypass = dict(bypass, identity_which='unknown')
    blocked = evaluate_capture_quality({'sequence_rounds': [unknown_bypass]})
    assert blocked['dynamic_status'] != 'complete'
    assert blocked['proof_round_refs'] == []


@pytest.mark.parametrize("mutator", [
    lambda r: r.update(sample_sha256="b" * 64),
    lambda r: r.update(package_matches=False),
    lambda r: r.update(identity_which="repackaged"),
    lambda r: r["quality_after_merge"].update(capture_apk_identity_which="unknown"),
])
def test_bypass_round_never_overrides_fatal_sample_package_or_identity_error(mutator):
    """PR-R5 红队 #4：任一非跳过轮存在样本绑定、包名不符或未知/非法 APK 身份时，bypass 轮不得解锁 complete。"""
    bad_round = row(1)
    mutator(bad_round)
    bypass = complete(2)
    bypass.update(kind="bypass", runtime_variant="modified-runtime", identity_which="wrapper")
    res = evaluate_capture_quality({"sequence_rounds": [bad_round, bypass]})
    assert res["dynamic_status"] != "complete"


def test_explained_inapplicable_targeting_does_not_create_failure():
    rows = [complete(1), complete(2), {'kind':'targeted', 'status':'skipped',
        'reason':'unpacked_evidence_or_supported_targeted_hook_missing'}]
    result = evaluate_capture_quality({'sequence_rounds':rows})
    assert result['dynamic_status'] == 'complete'
    assert result['not_applicable_round_refs'] == ['round-3']


def test_legacy_single_round_unchanged():
    assert evaluate_capture_quality(complete(1)['quality_after_merge'])['dynamic_status'] == 'complete'


@pytest.mark.parametrize('records',[[],{},[None]*4])
def test_invalid_ledger_returns_complete_failure_shape(records):
    result=evaluate_capture_quality({'sequence_rounds':records})
    assert result['dynamic_status']=='failed'
    assert result['target_attributed_count']==0
    assert result['bidirectional_target_count']==0
    assert 'runtime_variant' in result


def test_unexecuted_empty_sequence_does_not_invent_dynamic_material():
    from fxapk.core.closure.gates import _capture_meta
    from fxapk.core.models import Report
    report=Report(package_name='com.example.synthetic',meta={'capture_rounds':[]},endpoints=[],leads=[],findings=[],analyzer_status=[])
    assert _capture_meta(report)=={}


def test_healthy_floor_does_not_require_intentionally_absent_frida():
    from fxapk.dynamic.auto import _pass1_suggests_bypass
    payload={'endpoint_total':3,'capture_signals':{'hook_ready_status':'none'}}
    assert _pass1_suggests_bypass('done',payload,instrumentation_expected=False)[0] is False
    assert _pass1_suggests_bypass('done',payload)[0] is True  # Legacy instrumentation contract.


def test_actual_merge_to_closure_and_preparation_keeps_round_evidence(tmp_path):
    import hashlib
    import json
    from fxapk.core.models import Report
    from fxapk.core.closure.gates import _capture_meta
    from fxapk.core.phase2.preparation import _stage_observations
    from fxapk.dynamic.auto import _run_merge
    report=Report(package_name='com.example.synthetic',meta={
        'capture_apk_identity':{'which':'original','original':{'sha256':'a'*64}}},
        endpoints=[],leads=[],findings=[],analyzer_status=[])
    rows=[]
    for n, signals in [(1, complete(1)['quality_after_merge']), (2,{})]:
        p=tmp_path/f'capture{n}.json'
        p.write_text(json.dumps({'package_name':report.package_name,'runtime_variant':'original-runtime',
                                 'capture_signals':signals,'endpoints':[]}))
        digest=hashlib.sha256(p.read_bytes()).hexdigest()
        step,_=_run_merge(report,str(p),out_dir=str(tmp_path/f'out{n}'),base='synthetic',formats=['json'],
                          on_progress=None,evidence_namespace='capture:'+digest)
        record=row(n,**report.meta['capture_quality'])
        record.update(runtime_report_sha256=digest,merge_status=step['status'])
        rows.append(record)
    report.meta['capture_rounds']=rows
    quality=evaluate_capture_quality(_capture_meta(report))
    assert quality['dynamic_status']=='partial'
    assert quality['proof_round_refs']==['round-1']
    stage=_stage_observations({'meta':report.meta},report)
    assert stage['dynamic']['status']=='partial'
    assert stage['dynamic']['target_attributed_count']==1


def test_duplicate_artifact_does_not_count_as_two_completed_rounds():
    rows=[complete(1),complete(2)]
    rows[1]['runtime_report_sha256']=rows[0]['runtime_report_sha256']
    assert evaluate_capture_quality({'sequence_rounds':rows})['dynamic_status']=='partial'


@pytest.mark.parametrize('sample_hash',[None,'bad','b'*64])
def test_missing_or_mismatched_original_sample_binding_is_not_complete(sample_hash):
    item=complete(1)
    item['sample_sha256']=sample_hash
    assert evaluate_capture_quality({'sequence_rounds':[item]})['dynamic_status']!='complete'


def test_expected_sample_binding_rejects_foreign_and_mixed_rounds():
    foreign = complete(1)
    foreign["sample_sha256"] = "c" * 64
    foreign["original_sample_sha256"] = "c" * 64
    foreign_only = evaluate_capture_quality({"sequence_rounds": [foreign], "sample_sha256": "a" * 64})
    assert foreign_only["dynamic_status"] == "partial"
    assert foreign_only["proof_round_refs"] == []
    mixed = evaluate_capture_quality({"sequence_rounds": [complete(1), foreign], "sample_sha256": "a" * 64})
    assert mixed["dynamic_status"] == "partial"
    assert mixed["proof_round_refs"] == ["round-1"]
    assert "round-2" in mixed["incomplete_round_refs"]


def test_sticky_override_applies_at_evaluation_without_rewriting_rows():
    rows = [complete(1)]
    before = deepcopy(rows)
    result = evaluate_capture_quality(
        {
            "sequence_rounds": rows,
            "sample_sha256": "a" * 64,
            "sticky_runtime_variant": "modified-runtime",
            "sticky_capture_apk_identity_which": "wrapper",
        },
        strict_unmodified_closure=True,
    )
    assert rows == before
    assert result["dynamic_status"] == "partial"
    assert result["runtime_variant"] == "modified-runtime"
    assert result["proof_round_refs"] == []
    unbound = complete(1)
    unbound.pop("sample_sha256")
    unbound.pop("original_sample_sha256")
    unbound_result = evaluate_capture_quality(
        {
            "sequence_rounds": [unbound],
            "sample_sha256": "a" * 64,
            "sticky_runtime_variant": "modified-runtime",
            "sticky_capture_apk_identity_which": "unknown",
        },
        strict_unmodified_closure=True,
    )
    assert unbound_result["dynamic_status"] == "partial"
    assert unbound_result["runtime_variant"] == "modified-runtime"
    assert unbound_result["capture_apk_identity_which"] == "unknown"
    assert unbound_result["proof_round_refs"] == []

def test_report_path_without_sample_binding_yields_no_proof():
    rows = [complete(1)]
    required = evaluate_capture_quality({"sequence_rounds": rows, "sample_binding_required": True})
    assert required["dynamic_status"] == "partial"
    assert required["proof_round_refs"] == []
    legacy = evaluate_capture_quality({"sequence_rounds": rows})
    assert legacy["dynamic_status"] == "complete"
    assert legacy["proof_round_refs"] == ["round-1"]


def test_wrapper_override_never_masks_nested_unknown():
    item = complete(1)
    item["identity_which"] = "original"
    item["quality_after_merge"]["capture_apk_identity_which"] = "unknown"
    result = evaluate_capture_quality(
        {
            "sequence_rounds": [item],
            "sample_sha256": "a" * 64,
            "sticky_capture_apk_identity_which": "wrapper",
        }
    )
    assert result["dynamic_status"] != "complete"
    assert result["capture_apk_identity_which"] == "unknown"
    assert result["proof_round_refs"] == []

@pytest.mark.parametrize('mutate', [
    lambda r: r.pop('runtime_variant'),
    lambda r: r.pop('identity_which'),
    lambda r: r.update(identity_which='bogus'),
    lambda r: r.update(runtime_variant='bogus-runtime'),
])
def test_overrides_never_legitimize_missing_or_invalid_round_fields(mutate):
    item = complete(1)
    mutate(item)
    result = evaluate_capture_quality({
        'sequence_rounds': [item],
        'sample_sha256': 'a' * 64,
        'sticky_runtime_variant': 'modified-runtime',
        'sticky_capture_apk_identity_which': 'wrapper',
    })
    assert result['dynamic_status'] != 'complete'
    assert result['proof_round_refs'] == []


def test_sequence_result_carries_binding_context_and_is_stable_on_reevaluation():
    foreign = complete(2)
    foreign['sample_sha256'] = 'c' * 64
    foreign['original_sample_sha256'] = 'c' * 64
    rows = [complete(1), foreign]
    first = evaluate_capture_quality(
        {'sequence_rounds': rows, 'sample_sha256': 'a' * 64, 'sample_binding_required': True}
    )
    assert first['sample_sha256'] == 'a' * 64
    assert first['sample_binding_required'] is True
    assert first['proof_round_refs'] == ['round-1']
    second = evaluate_capture_quality(dict(first, sequence_rounds=rows))
    assert second['proof_round_refs'] == ['round-1']
    assert 'round-2' in second['incomplete_round_refs']

def _round(kind, variant, digest, *, complete=True, which='original'):
    item = row(1, channel_ready=True, business_candidate_count=1, target_attributed_count=1,
               bidirectional_target_count=1 if complete else 0,
               runtime_variant=variant, capture_apk_identity_which=which)
    item.update(kind=kind, runtime_variant=variant, identity_which=which,
                runtime_report_sha256=digest * 64)
    return item


def _evaluate_report(rounds, *, variant, which, strict):
    from fxapk.core.closure.gates import _capture_meta
    from fxapk.core.models import Report
    report = Report(
        package_name='com.example.synthetic',
        meta={'sample_sha256': 'a' * 64, 'runtime_variant': variant,
              'capture_apk_identity': {'which': which, 'original': {'sha256': 'a' * 64}},
              'capture_rounds': deepcopy(rounds)},
        endpoints=[], leads=[], findings=[], analyzer_status=[])
    meta = _capture_meta(report)
    assert set(meta) == {'sequence_rounds', 'quality_input_source', 'sample_binding_required', 'sample_sha256'}
    return evaluate_capture_quality(meta, strict_unmodified_closure=strict)


def test_report_level_variant_label_does_not_override_round_facts():
    rounds = [_round('baseline', 'original-runtime', 'b'), _round('bypass', 'modified-runtime', 'c')]
    strict = _evaluate_report(rounds, variant='modified-runtime', which='original', strict=True)
    assert strict['dynamic_status'] == 'partial'
    assert strict['proof_round_refs'] == ['round-1']
    assert strict['incomplete_round_refs'] == ['round-2']
    assert strict['sequence_business_evidence_status'] == 'complete'
    assert strict['selected_round_ref'] == 'round-1'
    assert strict['runtime_variant'] == 'original-runtime'
    assert strict['capture_apk_identity_which'] == 'original'
    default = _evaluate_report(rounds, variant='modified-runtime', which='original', strict=False)
    assert default['dynamic_status'] == 'complete'
    assert default['proof_round_refs'] == ['round-1', 'round-2']
    assert default['runtime_variant'] == 'modified-runtime'

    incomplete = [_round('baseline', 'original-runtime', 'b'),
                  _round('bypass', 'modified-runtime', 'c', complete=False)]
    partial_bypass = _evaluate_report(incomplete, variant='modified-runtime', which='original', strict=False)
    assert partial_bypass['runtime_variant'] == 'original-runtime'
    assert partial_bypass['proof_round_refs'] == ['round-1']

    single = _evaluate_report([_round('baseline', 'original-runtime', 'b')],
                              variant='modified-runtime', which='original', strict=True)
    assert single['dynamic_status'] == 'complete'
    assert single['proof_round_refs'] == ['round-1']


def test_report_level_identity_label_does_not_override_round_facts():
    rounds = [_round('baseline', 'original-runtime', 'b'),
              _round('bypass', 'modified-runtime', 'c', which='wrapper')]
    strict = _evaluate_report(rounds, variant='modified-runtime', which='wrapper', strict=True)
    assert strict['proof_round_refs'] == ['round-1']
    assert strict['capture_apk_identity_which'] == 'original'
    assert strict['selected_round_ref'] == 'round-1'
    default = _evaluate_report(rounds, variant='modified-runtime', which='wrapper', strict=False)
    assert default['dynamic_status'] == 'complete'
    assert default['proof_round_refs'] == ['round-1', 'round-2']
    assert default['capture_apk_identity_which'] == 'wrapper'

    originals = [_round('baseline', 'original-runtime', 'b'), _round('probe', 'original-runtime', 'c')]
    for strict_mode in (False, True):
        res = _evaluate_report(originals, variant='original-runtime', which='unknown', strict=strict_mode)
        assert res['dynamic_status'] == 'complete'
        assert res['proof_round_refs'] == ['round-1', 'round-2']
        assert res['capture_apk_identity_which'] == 'original'


def test_reevaluating_sequence_result_keeps_round_facts():
    rounds = [_round('baseline', 'original-runtime', 'b'), _round('bypass', 'modified-runtime', 'c')]
    first = evaluate_capture_quality({'sequence_rounds': rounds})
    assert first['runtime_variant'] == 'modified-runtime'
    assert first['selected_round_ref'] == 'round-2'
    assert not [key for key in first if key.startswith('sticky_')]
    second = evaluate_capture_quality(first, strict_unmodified_closure=True)
    assert second['proof_round_refs'] == ['round-1']
    assert second['runtime_variant'] == 'original-runtime'
    assert second['capture_apk_identity_which'] == 'original'


def test_sticky_markers_are_carried_in_result_and_stable_on_reevaluation():
    meta = {'sequence_rounds': [complete(1)], 'sample_sha256': 'a' * 64,
            'sticky_runtime_variant': 'modified-runtime', 'sticky_capture_apk_identity_which': 'wrapper'}
    first = evaluate_capture_quality(meta, strict_unmodified_closure=True)
    assert first['proof_round_refs'] == []
    assert first['sticky_runtime_variant'] == 'modified-runtime'
    assert first['sticky_capture_apk_identity_which'] == 'wrapper'
    second = evaluate_capture_quality(first, strict_unmodified_closure=True)
    assert second['proof_round_refs'] == []

    invalid = evaluate_capture_quality(
        {'sequence_rounds': [complete(1)], 'sample_sha256': 'a' * 64,
         'sticky_runtime_variant': 'original-runtime', 'sticky_capture_apk_identity_which': 'original'},
        strict_unmodified_closure=True)
    assert invalid['proof_round_refs'] == ['round-1']
    assert not [key for key in invalid if key.startswith('sticky_')]

def _signals_report(rounds, **meta):
    from fxapk.core.models import Report
    return Report(
        package_name='com.example.synthetic',
        meta={'capture_signals': {'sequence_rounds': deepcopy(rounds)}, **meta},
        endpoints=[], leads=[], findings=[], analyzer_status=[])


def test_capture_signals_sequence_rounds_are_bound_to_report_sample():
    from fxapk.core.closure.gates import _capture_meta
    bound = {'sample_sha256': 'a' * 64, 'capture_apk_identity': {'which': 'original', 'original': {'sha256': 'a' * 64}}}

    foreign = complete(1)
    foreign['sample_sha256'] = 'c' * 64
    foreign['original_sample_sha256'] = 'c' * 64
    meta = _capture_meta(_signals_report([foreign], **bound))
    assert meta['sample_binding_required'] is True
    assert meta['sample_sha256'] == 'a' * 64
    foreign_result = evaluate_capture_quality(meta)
    assert foreign_result['proof_round_refs'] == []
    assert foreign_result['dynamic_status'] != 'complete'

    own = evaluate_capture_quality(_capture_meta(_signals_report([complete(1)], **bound)))
    assert own['proof_round_refs'] == ['round-1']
    assert own['dynamic_status'] == 'complete'

    sticky_report = _signals_report([complete(1)], **bound, runtime_ebpf_ingest={
        'provenance_verified': True,
        'sticky_capture_apk_identity_which': 'wrapper',
        'sticky_runtime_variant': 'modified-runtime',
    })
    sticky_meta = _capture_meta(sticky_report)
    assert sticky_meta['sticky_capture_apk_identity_which'] == 'wrapper'
    assert sticky_meta['sticky_runtime_variant'] == 'modified-runtime'
    assert evaluate_capture_quality(sticky_meta, strict_unmodified_closure=True)['proof_round_refs'] == []

    unbound_meta = _capture_meta(_signals_report([complete(1)]))
    assert 'sample_sha256' not in unbound_meta
    assert evaluate_capture_quality(unbound_meta)['proof_round_refs'] == []

@pytest.mark.parametrize('records', [[], 'not-a-list'])
def test_invalid_sequence_result_states_no_proof_and_failed_business_evidence(records):
    result = evaluate_capture_quality({'sequence_rounds': records})
    assert result['dynamic_status'] == 'failed'
    assert result['reason'] == 'invalid_capture_sequence'
    assert result['sequence_collection_status'] == 'failed'
    assert result['proof_round_refs'] == []
    assert result['sequence_business_evidence_status'] == 'failed'

@pytest.mark.parametrize('bad_hash', ['not-a-sha', None, '', 123],
                         ids=['malformed', 'none', 'empty', 'non_string'])
def test_invalid_explicit_sample_hash_stays_bound_on_reevaluation(bad_hash):
    first = evaluate_capture_quality({'sequence_rounds': [complete(1)], 'sample_sha256': bad_hash})
    assert first['dynamic_status'] == 'partial'
    assert first['proof_round_refs'] == []
    assert first['incomplete_round_refs'] == ['round-1']
    assert first['sample_binding_required'] is True
    assert 'sample_sha256' not in first
    second = evaluate_capture_quality(first)
    assert second['dynamic_status'] == 'partial'
    assert second['proof_round_refs'] == []
    assert second['incomplete_round_refs'] == ['round-1']

    plain = evaluate_capture_quality({'sequence_rounds': [complete(1)]})
    assert plain['dynamic_status'] == 'complete'
    assert plain['proof_round_refs'] == ['round-1']
    assert 'sample_binding_required' not in plain


def test_capture_rounds_branch_reads_sticky_markers_from_runtime_capture_quality():
    from fxapk.core.closure.gates import _capture_meta
    from fxapk.core.models import Report

    def build(**extra):
        return Report(
            package_name='com.example.synthetic',
            meta={'sample_sha256': complete(1)['sample_sha256'], 'capture_rounds': [complete(1)], **extra},
            endpoints=[], leads=[], findings=[], analyzer_status=[])

    sticky = build(runtime_capture_quality={'sticky_capture_apk_identity_which': 'unknown'})
    assert _capture_meta(sticky)['sticky_capture_apk_identity_which'] == 'unknown'
    result = evaluate_capture_quality(_capture_meta(sticky))
    assert result['dynamic_status'] == 'partial'
    assert result['proof_round_refs'] == []

    plain_report = build()
    assert 'sticky_capture_apk_identity_which' not in _capture_meta(plain_report)
    plain = evaluate_capture_quality(_capture_meta(plain_report))
    assert plain['dynamic_status'] == 'complete'
    assert plain['proof_round_refs'] == ['round-1']


def test_non_string_sticky_markers_are_ignored_without_raising():
    from fxapk.core.closure.gates import _capture_meta
    from fxapk.core.models import Report

    def build(**extra):
        return Report(
            package_name='com.example.synthetic',
            meta={'sample_sha256': complete(1)['sample_sha256'], 'capture_rounds': [complete(1)], **extra},
            endpoints=[], leads=[], findings=[], analyzer_status=[])

    quality = {'sticky_capture_apk_identity_which': ['unknown'], 'sticky_runtime_variant': ['modified-runtime']}
    report = build(capture_quality=quality)
    meta = _capture_meta(report)
    assert 'sticky_capture_apk_identity_which' not in meta
    assert 'sticky_runtime_variant' not in meta
    result = evaluate_capture_quality(meta, strict_unmodified_closure=True)
    assert result['dynamic_status'] == 'complete'
    assert result['proof_round_refs'] == ['round-1']

    with_receipt = build(capture_quality=quality, runtime_ebpf_ingest={
        'provenance_verified': True, 'sticky_capture_apk_identity_which': {'which': 'unknown'}})
    meta2 = _capture_meta(with_receipt)
    assert 'sticky_capture_apk_identity_which' not in meta2
    result2 = evaluate_capture_quality(meta2, strict_unmodified_closure=True)
    assert result2['dynamic_status'] == 'complete'
    assert result2['proof_round_refs'] == ['round-1']

    valid = build(capture_quality=quality, runtime_ebpf_ingest={
        'provenance_verified': True, 'sticky_capture_apk_identity_which': 'unknown'})
    assert _capture_meta(valid)['sticky_capture_apk_identity_which'] == 'unknown'
    result3 = evaluate_capture_quality(_capture_meta(valid))
    assert result3['dynamic_status'] == 'partial'
    assert result3['proof_round_refs'] == []
