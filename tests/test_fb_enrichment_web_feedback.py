"""Targeted recheck and independent web evidence states; all I/O mocked."""
import pytest

from fxapk.core import enrichment_recovery as recovery
from fxapk.core.batch_enrich import Target
from fxapk.core.web_observations import project_evidence_states


class Adapter:
    def __init__(self, name):
        self.name = name


A, B, C = Target('a.example.com', 'domain'), Target('b.example.com', 'domain'), Target('c.example.com', 'domain')


def rec(target, provider, status, error=None):
    state = {'status': status}
    if error:
        state['error_type'] = error
    return {'target': target.value, 'kind': target.kind, 'source_status': {provider: state}}


RECORDS = [
    rec(A, 'fofa', 'hit'),
    rec(B, 'fofa', 'failed', 'rate_limited'),
    rec(B, 'fofa', 'failed', 'rate_limited'),  # duplicate attempt
    rec(C, 'fofa', 'skipped', 'dns_resolution_failed'),
    rec(A, 'hunter', 'failed', 'timeout'),
    rec(A, 'hunter', 'no_record'),  # later success supersedes failure
    rec(C, 'hunter', 'failed', 'weird_raw_code'),
    rec(Target('x.example.com', 'domain'), 'fofa', 'failed', 'timeout'),  # not an original target
    rec(A, 'shodan', 'failed', 'timeout'),  # not an original source
]


def test_gap_summary_counts_final_gaps_by_safe_category():
    assert recovery.summarize_gaps(RECORDS) == {
        'dns_failure': 1, 'other': 1, 'rate_limited_429': 1, 'timeout': 2,
    }
    assert set(recovery.summarize_gaps(RECORDS)) <= recovery.GAP_CATEGORY_NAMES


def test_gap_summary_and_coverage_ignore_unselected_legacy_providers():
    from fxapk.core.enrichment_coverage import CONTRACTS, build_coverage
    from fxapk.enrichers.infrastructure import DnsRecordsEnricher
    from tests.test_enrichment_repairs import Session

    session = Session({'Status': 0, 'Answer': []})
    dns = DnsRecordsEnricher(session=session)
    contracts = {'dns_records': CONTRACTS['dns_records']} if 'dns_records' in CONTRACTS else {}
    legacy = rec(A, 'internetdb', 'failed', 'timeout')  # historical, not selected now
    unscoped = {'target': A.value, 'kind': A.kind,
                'source_status': {'threatbook': {'status': 'skipped'}}}
    current = {**rec(A, 'dns_records', 'no_record'), 'source_contracts': contracts}
    ledger = [legacy, unscoped, current]
    coverage = build_coverage([A], [dns], ledger, {}, case_id='case-1')
    assert coverage['coverage_complete'] is True and coverage['unresolved_cells'] == 0
    selected = frozenset(coverage['providers'])
    assert recovery.summarize_gaps(ledger, provider_names=selected) == {}
    # Without the selection filter the legacy timeout would leak.
    assert recovery.summarize_gaps(ledger) != {}

    # A real gap on the chosen provider still counts.
    failing = ledger + [{**rec(A, 'dns_records', 'failed', 'timeout'), 'source_contracts': contracts}]
    assert recovery.summarize_gaps(failing, provider_names=selected) == {'timeout': 1}
    assert session.calls == []


def test_recheck_selects_only_recorded_gaps_deduplicated_and_within_budget(monkeypatch):
    calls = []

    def fake(targets, enrichers, *, mode, env):
        calls.append((targets[0].value, enrichers[0].name, mode))
        return [{'target': targets[0].value, 'kind': 'domain',
                 'source_status': {enrichers[0].name: {'status': 'hit'}}}]

    monkeypatch.setattr(recovery.batch, 'enrich_targets', fake)
    fofa, hunter = Adapter('fofa'), Adapter('hunter')
    sink, events = [], []

    def reserve(target, enricher, units):
        events.append(('reserve', target.value, enricher.name, units))
        return f'r{len(events)}'

    def traced(targets, enrichers, *, mode, env):
        events.append(('call', targets[0].value, enrichers[0].name))
        return fake(targets, enrichers, mode=mode, env=env)

    monkeypatch.setattr(recovery.batch, 'enrich_targets', traced)
    out = recovery.targeted_recheck(
        RECORDS, [A, B, C], [fofa, hunter], budget={'fofa': 1, 'hunter': 5},
        mode='passive', env={}, on_record=sink.append, reserve=reserve, user_confirmed=True)
    # fofa budget of 1 caps two gaps; A/fofa success and A/hunter superseded untouched.
    assert calls == [('b.example.com', 'fofa', 'passive'), ('c.example.com', 'hunter', 'passive')]
    assert sink == out and all(r['recovery']['retry'] is False for r in out)
    # Each pair is durably reserved before its own request, and the record names it.
    assert [e[0] for e in events] == ['reserve', 'call', 'reserve', 'call']
    assert [r['recovery']['reservation_id'] for r in out] == ['r1', 'r3']


def test_recheck_requires_explicit_user_request_and_passive_mode(monkeypatch):
    monkeypatch.setattr(recovery.batch, 'enrich_targets', lambda *a, **k: pytest.fail('no I/O'))
    kwargs = dict(budget={'fofa': 1}, env={}, on_record=lambda r: None,
                  reserve=lambda *a: pytest.fail('no reservation'))
    with pytest.raises(PermissionError):
        recovery.targeted_recheck(RECORDS, [B], [Adapter('fofa')], mode='passive',
                                  user_confirmed=False, **kwargs)
    with pytest.raises(ValueError):
        recovery.targeted_recheck(RECORDS, [B], [Adapter('fofa')], mode='active',
                                  user_confirmed=True, **kwargs)


def test_zero_budget_selects_nothing():
    assert recovery.select_recheck(RECORDS, [A, B, C], [Adapter('fofa')], {}) == []


@pytest.mark.parametrize('item,expected', [
    ({'request_emitted': True},
     {'request_emitted': 'yes', 'response_body_obtained': 'unknown',
      'apk_validation_passed': 'unknown', 'package_binding_proven': 'unknown'}),
    ({'request_emitted': True, 'response_body_obtained': True, 'apk_validation_passed': True},
     {'request_emitted': 'yes', 'response_body_obtained': 'yes',
      'apk_validation_passed': 'yes', 'package_binding_proven': 'unknown'}),
    ({'request_emitted': True, 'response_body_obtained': True, 'apk_validation_passed': True,
      'package_binding_proven': True},
     dict.fromkeys(['request_emitted', 'response_body_obtained', 'apk_validation_passed',
                    'package_binding_proven'], 'yes')),
    ({'request_emitted': True, 'response_body_obtained': False, 'package_binding_proven': 'true'},
     {'request_emitted': 'yes', 'response_body_obtained': 'no',
      'apk_validation_passed': 'unknown', 'package_binding_proven': 'unknown'}),
    (None, dict.fromkeys(['request_emitted', 'response_body_obtained', 'apk_validation_passed',
                          'package_binding_proven'], 'unknown')),
])
def test_web_evidence_states_are_independent_and_missing_is_unknown(item, expected):
    assert project_evidence_states(item) == expected


def test_digest_rows_project_web_states_without_cross_inference():
    from fxapk.core.web_observations import digest_web_observations

    sha = 'a' * 64
    base = {
        'schema_version': 'fxapk-web-observation-attachment/1', 'provider': 'rea',
        'source_sha256': sha, 'bundle_relative_path': f'external_observations/{sha}/',
        'request_count': 1, 'script_count': 0, 'async_count': 0, 'action_count': 0,
        'identity': 'unknown', 'coverage_status': 'partial', 'gaps': [],
        'bundle_integrity_checked': True, 'provenance_authenticated': False,
        'target_app_attribution_verified': False, 'click_attribution_verified': False,
        'closure_evaluated': False,
    }
    emitted_only = {**base, 'request_emitted': True}
    validated_unbound = {**base, 'request_emitted': True, 'response_body_obtained': True,
                         'apk_validation_passed': True}
    rows = digest_web_observations([emitted_only, validated_unbound, None])['observations']
    assert rows[0]['evidence_states'] == {
        'request_emitted': 'yes', 'response_body_obtained': 'unknown',
        'apk_validation_passed': 'unknown', 'package_binding_proven': 'unknown'}
    assert rows[1]['evidence_states']['apk_validation_passed'] == 'yes'
    assert rows[1]['evidence_states']['package_binding_proven'] == 'unknown'
    assert set(rows[2]['evidence_states'].values()) == {'unknown'}


def test_consumed_units_ignores_records_without_network_and_foreign_targets():
    fofa = Adapter('fofa')
    records = RECORDS + [{'target': B.value, 'kind': 'domain', 'recovery': {'network_attempted': False},
                          'source_status': {'fofa': {'status': 'skipped'}}}]
    assert recovery.consumed_units(records, [A, B, C], [fofa]) == {'fofa': 4}


def test_max_targets_bounds_distinct_recheck_targets():
    plan = recovery.select_recheck(RECORDS, [A, B, C], [Adapter('fofa'), Adapter('hunter')],
                                   {'fofa': 5, 'hunter': 5}, max_targets=1)
    assert [(t.value, e.name) for t, e in plan] == [('b.example.com', 'fofa')]


def _cli(tmp_path, monkeypatch, adapter, *args):
    import json
    from typer.testing import CliRunner
    from fxapk import cli

    monkeypatch.setattr('fxapk.core.registry.discover_enrichers', lambda: [adapter])
    targets = tmp_path / 'targets.txt'
    targets.write_text('a.example.test\nb.example.test\n', encoding='utf-8')
    result = CliRunner().invoke(cli.app, ['enrich', 'batch', '--targets', str(targets),
                                          '--out', str(tmp_path / 'out'), *args])
    return result.exit_code, (json.loads(result.output) if result.output.strip().startswith('{') else {})


def test_cli_recheck_uses_remaining_original_budget_only(tmp_path, monkeypatch):
    from fxapk.enrichers.infrastructure import DnsRecordsEnricher
    from tests.test_enrichment_repairs import Session

    failing = Session({}, 302)
    code, summary = _cli(tmp_path, monkeypatch, DnsRecordsEnricher(session=failing),
                         '--no-dry-run', '--case-id', 'case-1', '--max-targets', '1')
    assert code == 0
    calls = len(failing.calls)
    assert calls > 0
    assert summary['gap_total'] == 1
    assert set(summary['gap_categories']) <= recovery.GAP_CATEGORY_NAMES

    # Dry-run plan: one recorded gap, the never-attempted second target is not selected.
    code, plan = _cli(tmp_path, monkeypatch, DnsRecordsEnricher(session=failing),
                      '--recheck-gaps', '--case-id', 'case-1')
    assert code == 0 and plan['dry_run'] is True and plan['recheck_planned_pairs'] == 1
    assert len(failing.calls) == calls
    spent = plan['recheck_budget']['consumed_units_upper_bound']
    approved = plan['recheck_budget']['approved_units']
    assert all(spent[name] <= approved[name] for name in approved)

    working = Session({'Status': 0, 'Answer': []})
    code, done = _cli(tmp_path, monkeypatch, DnsRecordsEnricher(session=working),
                      '--recheck-gaps', '--no-dry-run', '--case-id', 'case-1')
    assert code == 0 and done['recheck_attempt_records'] == 1
    assert 0 < len(working.calls) <= done['estimated_requests']

    # Original approval is now fully spent; nothing further is planned.
    code, again = _cli(tmp_path, monkeypatch, DnsRecordsEnricher(session=working),
                       '--recheck-gaps', '--case-id', 'case-1')
    assert code == 0 and again['recheck_planned_pairs'] == 0


def test_cli_recheck_fails_closed_without_original_budget(tmp_path, monkeypatch):
    from fxapk.enrichers.infrastructure import DnsRecordsEnricher
    from tests.test_enrichment_repairs import Session

    session = Session({}, 302)
    code, summary = _cli(tmp_path, monkeypatch, DnsRecordsEnricher(session=session),
                         '--recheck-gaps', '--no-dry-run', '--case-id', 'case-1')
    assert code == 2 and summary['recheck_blocked'] == 'original_budget_provenance_missing'
    assert session.calls == []


def test_reservations_settle_once_never_release_and_bind_scope(tmp_path):
    fofa = Adapter('fofa')
    binding = recovery.budget_binding('case-1', 't' * 64, 'b' * 64)
    path = tmp_path / 'reservations.ndjson'
    recovery.init_reservation_journal(path, binding)
    settled = recovery.append_reservation(path, binding, B, fofa, 1)
    recovery.append_reservation(path, binding, C, fofa, 1)  # crashed before its record
    foreign = recovery.append_reservation(path, binding, A, fofa, 1)
    items = recovery.load_reservations(path, binding, [fofa])
    records = [
        {**rec(B, 'fofa', 'hit'), 'recovery': {'reservation_id': settled}},
        # Another pair's record quoting A's reservation id does not settle it.
        {**rec(B, 'fofa', 'hit'), 'recovery': {'reservation_id': foreign}},
    ]
    assert recovery.unsettled_units(items, records, [fofa]) == {'fofa': 2}
    assert recovery.consumed_units(records, [A, B, C], [fofa]) == {'fofa': 2}
    with pytest.raises(recovery.ReservationError):
        recovery.load_reservations(path, recovery.budget_binding('case-1', 't' * 64, 'c' * 64), [fofa])
    with pytest.raises(recovery.ReservationError):
        recovery.load_reservations(path, binding, [Adapter('hunter')])
    path.write_bytes(path.read_bytes() + b'{"schema": "enrich')
    with pytest.raises(recovery.ReservationError):
        recovery.load_reservations(path, binding, [fofa])


def _seed_failed_first_run(tmp_path, monkeypatch):
    from fxapk.enrichers.infrastructure import DnsRecordsEnricher
    from tests.test_enrichment_repairs import Session

    code, _ = _cli(tmp_path, monkeypatch, DnsRecordsEnricher(session=Session({}, 302)),
                   '--no-dry-run', '--case-id', 'case-1', '--max-targets', '1')
    assert code == 0


def test_cli_crash_after_request_keeps_units_reserved_across_restart(tmp_path, monkeypatch):
    import json
    from fxapk.commands import enrich as enrich_cmd
    from fxapk.enrichers.infrastructure import DnsRecordsEnricher
    from tests.test_enrichment_repairs import Session

    _seed_failed_first_run(tmp_path, monkeypatch)
    working = Session({'Status': 0, 'Answer': []})
    original_append = enrich_cmd._append_ndjson

    def crash(records, path):
        raise OSError('simulated crash before ledger write')

    monkeypatch.setattr(enrich_cmd, '_append_ndjson', crash)
    code, _ = _cli(tmp_path, monkeypatch, DnsRecordsEnricher(session=working),
                   '--recheck-gaps', '--no-dry-run', '--case-id', 'case-1')
    assert code == 2 and len(working.calls) > 0
    sent = len(working.calls)
    monkeypatch.setattr(enrich_cmd, '_append_ndjson', original_append)

    # Restart: the reserved units are still debited, so nothing can be spent twice.
    code, plan = _cli(tmp_path, monkeypatch, DnsRecordsEnricher(session=working),
                      '--recheck-gaps', '--case-id', 'case-1')
    assert code == 0 and plan['recheck_planned_pairs'] == 0
    assert sum(plan['recheck_budget']['reserved_unsettled_units'].values()) > 0
    assert set(plan['recheck_budget']['remaining_units'].values()) == {0}
    assert plan['recheck_budget']['authority'] == 'unsigned_local_record'
    code, again = _cli(tmp_path, monkeypatch, DnsRecordsEnricher(session=working),
                       '--recheck-gaps', '--no-dry-run', '--case-id', 'case-1')
    assert code == 0 and again['recheck_attempt_records'] == 0 and len(working.calls) == sent

    # Editing the mutable budget record cannot grant new units: reservations no longer bind.
    budget_path = tmp_path / 'out' / 'enrichment-budget.json'
    data = json.loads(budget_path.read_text(encoding='utf-8'))
    data['approved_units'] = {name: value + 100 for name, value in data['approved_units'].items()}
    budget_path.write_text(json.dumps(data), encoding='utf-8')
    code, blocked = _cli(tmp_path, monkeypatch, DnsRecordsEnricher(session=working),
                         '--recheck-gaps', '--no-dry-run', '--case-id', 'case-1')
    assert code == 2 and blocked['recheck_blocked'] == 'reservation_ledger_unverified'
    assert len(working.calls) == sent


def test_cli_torn_reservation_write_fails_closed_before_any_request(tmp_path, monkeypatch):
    from fxapk.enrichers.infrastructure import DnsRecordsEnricher
    from tests.test_enrichment_repairs import Session

    _seed_failed_first_run(tmp_path, monkeypatch)
    working = Session({'Status': 0, 'Answer': []})
    original = recovery.append_reservation

    def torn(path, *args):
        with open(path, 'ab') as stream:
            stream.write(b'{"schema": "enrich')
        raise OSError('simulated torn write')

    monkeypatch.setattr(recovery, 'append_reservation', torn)
    code, _ = _cli(tmp_path, monkeypatch, DnsRecordsEnricher(session=working),
                   '--recheck-gaps', '--no-dry-run', '--case-id', 'case-1')
    assert code == 2 and working.calls == []
    monkeypatch.setattr(recovery, 'append_reservation', original)
    for extra in ((), ('--no-dry-run',)):
        code, summary = _cli(tmp_path, monkeypatch, DnsRecordsEnricher(session=working),
                             '--recheck-gaps', '--case-id', 'case-1', *extra)
        assert code == 2 and summary['recheck_blocked'] == 'reservation_ledger_unverified'
    assert working.calls == []


def test_cli_racing_invocation_is_serialized_and_stale_plan_refused(tmp_path, monkeypatch):
    import json
    from contextlib import contextmanager
    from fxapk.enrichers.infrastructure import DnsRecordsEnricher
    from tests.test_enrichment_repairs import Session

    _seed_failed_first_run(tmp_path, monkeypatch)
    working = Session({'Status': 0, 'Answer': []})
    monkeypatch.setattr(recovery, 'LOCK_TIMEOUT_SECONDS', 0)
    with recovery.output_lock(tmp_path / 'out'):
        code, recheck = _cli(tmp_path, monkeypatch, DnsRecordsEnricher(session=working),
                             '--recheck-gaps', '--no-dry-run', '--case-id', 'case-1')
        assert code == 2 and recheck['recheck_blocked'] == 'output_directory_busy'
        code, normal = _cli(tmp_path, monkeypatch, DnsRecordsEnricher(session=working),
                            '--no-dry-run', '--case-id', 'case-1')
        assert code == 2 and normal['dry_run'] is False and 'error' in normal
    assert working.calls == []

    # Another invocation appends between planning and lock acquisition.
    real_lock = recovery.output_lock

    @contextmanager
    def racing(directory):
        with open(directory / 'enrich.ndjson', 'ab') as stream:
            stream.write(json.dumps({'target': 'b.example.test', 'kind': 'domain',
                                     'source_status': {}}).encode('utf-8') + b'\n')
        with real_lock(directory):
            yield

    monkeypatch.setattr(recovery, 'output_lock', racing)
    code, stale = _cli(tmp_path, monkeypatch, DnsRecordsEnricher(session=working),
                       '--no-dry-run', '--case-id', 'case-1')
    assert code == 2 and stale['blocked'] == 'ledger_changed_concurrently'
    assert working.calls == []


def _journal(tmp_path):
    return tmp_path / 'out' / recovery.RESERVATIONS_NAME


def _recheck(tmp_path, monkeypatch, session, *extra):
    from fxapk.enrichers.infrastructure import DnsRecordsEnricher

    return _cli(tmp_path, monkeypatch, DnsRecordsEnricher(session=session),
                '--recheck-gaps', '--case-id', 'case-1', *extra)


def test_first_scoped_run_writes_bound_journal_header_before_any_charge(tmp_path, monkeypatch):
    import hashlib
    import json

    _seed_failed_first_run(tmp_path, monkeypatch)
    lines = _journal(tmp_path).read_bytes().splitlines()
    header = json.loads(lines[0])
    budget_sha = hashlib.sha256((tmp_path / 'out' / 'enrichment-budget.json').read_bytes()).hexdigest()
    target_sha = hashlib.sha256((tmp_path / 'targets.txt').read_bytes()).hexdigest()
    assert header == {'schema': recovery.RESERVATION_JOURNAL_SCHEMA,
                      **recovery.budget_binding('case-1', target_sha, budget_sha)}
    events = [json.loads(line) for line in lines[1:]]
    assert [e['event'] for e in events] == ['begin', 'end']
    assert events[0]['run_id'] == events[1]['run_id']
    assert all(e['schema'] == recovery.NORMAL_RUN_SCHEMA for e in events)


def test_journal_lost_after_request_and_failed_ledger_append_fails_closed(tmp_path, monkeypatch):
    from fxapk.commands import enrich as enrich_cmd
    from tests.test_enrichment_repairs import Session

    _seed_failed_first_run(tmp_path, monkeypatch)
    working = Session({'Status': 0, 'Answer': []})
    original_append = enrich_cmd._append_ndjson

    def crash(records, path):
        raise OSError('simulated crash before ledger write')

    monkeypatch.setattr(enrich_cmd, '_append_ndjson', crash)
    code, _ = _recheck(tmp_path, monkeypatch, working, '--no-dry-run')
    assert code == 2 and len(working.calls) > 0
    sent = len(working.calls)
    monkeypatch.setattr(enrich_cmd, '_append_ndjson', original_append)
    _journal(tmp_path).unlink()
    for extra in ((), ('--no-dry-run',)):
        code, summary = _recheck(tmp_path, monkeypatch, working, *extra)
        assert code == 2 and summary['recheck_blocked'] == 'reservation_ledger_unverified'
    assert len(working.calls) == sent


@pytest.mark.parametrize('damage', ['delete', 'blank', 'malformed', 'altered_header'])
def test_missing_or_damaged_journal_blocks_recheck_without_network(tmp_path, monkeypatch, damage):
    import json
    from tests.test_enrichment_repairs import Session

    _seed_failed_first_run(tmp_path, monkeypatch)
    path = _journal(tmp_path)
    if damage == 'delete':  # Also models an older receipt that predates the journal.
        path.unlink()
    elif damage == 'blank':
        path.write_bytes(b'')
    elif damage == 'malformed':
        path.write_bytes(b'not json\n')
    else:
        first, *rest = path.read_bytes().splitlines(keepends=True)
        header = json.loads(first)
        header['budget_sha256'] = '0' * 64
        path.write_bytes(json.dumps(header).encode('utf-8') + b'\n' + b''.join(rest))
    working = Session({'Status': 0, 'Answer': []})
    for extra in ((), ('--no-dry-run',)):
        code, summary = _recheck(tmp_path, monkeypatch, working, *extra)
        assert code == 2 and summary['recheck_blocked'] == 'reservation_ledger_unverified'
    assert working.calls == []


def test_interrupted_normal_run_permanently_blocks_recheck(tmp_path, monkeypatch):
    from fxapk.core import batch_enrich
    from tests.test_enrichment_repairs import Session

    _seed_failed_first_run(tmp_path, monkeypatch)
    sent = []

    def interrupted(*args, **kwargs):
        sent.append(1)  # Synthetic provider I/O happened; ledger row never persisted.
        raise OSError('synthetic interruption')

    monkeypatch.setattr(batch_enrich, 'enrich_targets', interrupted)
    code, _ = _cli(tmp_path, monkeypatch, recovery_dns(), '--no-dry-run', '--case-id', 'case-1')
    assert code == 2 and sent == [1]
    monkeypatch.undo()
    working = Session({'Status': 0, 'Answer': []})
    for extra in ((), ('--no-dry-run',)):
        code, summary = _recheck(tmp_path, monkeypatch, working, *extra)
        assert code == 2 and summary['recheck_blocked'] == 'reservation_ledger_unverified'
    assert working.calls == []
    # A later clean ordinary run appends a closed pair but cannot erase the uncertainty.
    code, _ = _cli(tmp_path, monkeypatch, recovery_dns(Session({'Status': 0, 'Answer': []})),
                   '--no-dry-run', '--case-id', 'case-1')
    assert code == 0
    for extra in ((), ('--no-dry-run',)):
        code, summary = _recheck(tmp_path, monkeypatch, working, *extra)
        assert code == 2 and summary['recheck_blocked'] == 'reservation_ledger_unverified'
    assert working.calls == []
    assert b'synthetic' not in _journal(tmp_path).read_bytes()


def recovery_dns(session=None):
    from fxapk.enrichers.infrastructure import DnsRecordsEnricher
    from tests.test_enrichment_repairs import Session

    return DnsRecordsEnricher(session=session or Session({}, 302))


def test_existing_journal_is_never_overwritten_by_new_budget(tmp_path, monkeypatch):
    from fxapk.enrichers.infrastructure import DnsRecordsEnricher
    from tests.test_enrichment_repairs import Session

    (tmp_path / 'out').mkdir()
    _journal(tmp_path).write_bytes(b'stale\n')
    session = Session({}, 302)
    code, _ = _cli(tmp_path, monkeypatch, DnsRecordsEnricher(session=session),
                   '--no-dry-run', '--case-id', 'case-1')
    assert code == 2 and session.calls == []
    assert _journal(tmp_path).read_bytes() == b'stale\n'


@pytest.mark.parametrize('record', [
    {'target': ['b.example.com'], 'kind': 'domain', 'source_status': {'fofa': {'status': 'hit'}}},
    {'target': 'b.example.com', 'kind': {'k': 1}, 'source_status': {'fofa': {'status': 'hit'}}},
    {'target': 'b.example.com', 'kind': 'domain', 'source_status': {'fofa': {'status': ['failed']}}},
    {'target': 'b.example.com', 'kind': 'domain', 'source_status': ['fofa']},
    {'target': 'b.example.com', 'kind': 'domain', 'source_status': {'fofa': {'status': 'hit'}},
     'recovery': {'reservation_id': ['r1']}},
    {'target': 'b.example.com', 'kind': 'domain', 'source_status': {'fofa': {'status': 'hit'}},
     'recovery': {'network_attempted': 'no'}},
])
def test_unhashable_or_malformed_spend_fields_refuse_without_crash(record):
    fofa = Adapter('fofa')
    records = [*RECORDS, record]
    with pytest.raises(recovery.ReservationError):
        recovery.consumed_units(records, [A, B, C], [fofa])
    with pytest.raises(recovery.ReservationError):
        recovery.unsettled_units([], records, [fofa])
    # Gap views never crash on the same input.
    recovery.summarize_gaps(records)
    recovery.select_recheck(records, [A, B, C], [fofa], {'fofa': 5})


def test_malformed_ledger_record_blocks_cli_recheck_without_network(tmp_path, monkeypatch):
    import json
    from tests.test_enrichment_repairs import Session

    _seed_failed_first_run(tmp_path, monkeypatch)
    with open(tmp_path / 'out' / 'enrich.ndjson', 'ab') as stream:
        stream.write(json.dumps({'target': 'a.example.test', 'kind': 'domain',
                                 'source_status': {'dns_records': {'status': ['failed']}}}).encode('utf-8') + b'\n')
    working = Session({'Status': 0, 'Answer': []})
    for extra in ((), ('--no-dry-run',)):
        code, summary = _recheck(tmp_path, monkeypatch, working, *extra)
        assert code == 2 and summary['recheck_blocked'] == 'reservation_ledger_unverified'
    assert working.calls == []


def test_load_reservations_rejects_unhashable_provider(tmp_path):
    import json

    binding = recovery.budget_binding('case-1', 't' * 64, 'b' * 64)
    path = tmp_path / 'reservations.ndjson'
    recovery.init_reservation_journal(path, binding)
    row = {'schema': recovery.RESERVATION_SCHEMA, 'reservation_id': 'r1', **binding,
           'target': 'b.example.com', 'kind': 'domain', 'provider': ['fofa'], 'units': 1}
    with open(path, 'ab') as stream:
        stream.write(json.dumps(row).encode('utf-8') + b'\n')
    with pytest.raises(recovery.ReservationError):
        recovery.load_reservations(path, binding, [Adapter('fofa')])


def test_load_reservations_rejects_unhashable_normal_run_event(tmp_path):
    import json

    binding = recovery.budget_binding('case-1', 't' * 64, 'b' * 64)
    path = tmp_path / 'reservations.ndjson'
    recovery.init_reservation_journal(path, binding)
    row = {'schema': recovery.NORMAL_RUN_SCHEMA, 'event': ['begin'], 'run_id': 'r1', **binding}
    with open(path, 'ab') as stream:
        stream.write(json.dumps(row).encode('utf-8') + b'\n')
    with pytest.raises(recovery.ReservationError):
        recovery.load_reservations(path, binding, [Adapter('fofa')])


def test_preexisting_nonempty_ledger_creates_no_journal_and_blocks_recheck(tmp_path, monkeypatch):
    import json
    from tests.test_enrichment_repairs import Session

    out_dir = tmp_path / 'out'
    out_dir.mkdir()
    (out_dir / 'enrichment-scope.json').write_text(
        json.dumps({'schema': 'enrichment-scope-1', 'case_id': 'case-1'}), encoding='utf-8')
    (out_dir / 'enrich.ndjson').write_text(
        json.dumps({'target': 'a.example.test', 'kind': 'domain',
                    'source_status': {'dns_records': {'status': 'failed', 'error_type': 'timeout'}}}) + '\n',
        encoding='utf-8')
    code, _ = _cli(tmp_path, monkeypatch, recovery_dns(Session({'Status': 0, 'Answer': []})),
                   '--no-dry-run', '--case-id', 'case-1', '--max-targets', '1')
    assert code == 0
    assert not _journal(tmp_path).exists()
    working = Session({'Status': 0, 'Answer': []})
    for extra in ((), ('--no-dry-run',)):
        code, summary = _recheck(tmp_path, monkeypatch, working, *extra)
        assert code == 2 and summary['recheck_blocked'] == 'reservation_ledger_unverified'
    assert working.calls == []


def test_records_without_ledger_refuses_to_write_end_and_blocks_recheck(tmp_path, monkeypatch):
    from fxapk.commands import enrich as enrich_cmd
    from tests.test_enrichment_repairs import Session

    monkeypatch.setattr(enrich_cmd, '_append_ndjson', lambda records, path: None)
    code, _ = _cli(tmp_path, monkeypatch, recovery_dns(Session({}, 302)),
                   '--no-dry-run', '--case-id', 'case-1', '--max-targets', '1')
    assert code == 2
    monkeypatch.undo()
    working = Session({'Status': 0, 'Answer': []})
    for extra in ((), ('--no-dry-run',)):
        code, summary = _recheck(tmp_path, monkeypatch, working, *extra)
        assert code == 2 and summary['recheck_blocked'] == 'reservation_ledger_unverified'
    assert working.calls == []


def test_same_case_changed_targets_with_overlap_refuses_without_network_and_preserves_recheck(
    tmp_path, monkeypatch
):
    import json
    from typer.testing import CliRunner
    from fxapk import cli
    from fxapk.enrichers.infrastructure import DnsRecordsEnricher
    from tests.test_enrichment_repairs import Session

    _seed_failed_first_run(tmp_path, monkeypatch)
    journal_before = _journal(tmp_path).read_bytes()
    budget_before = (tmp_path / 'out' / 'enrichment-budget.json').read_bytes()

    changed = tmp_path / 'targets_changed.txt'
    changed.write_text('a.example.test\nc.example.test\n', encoding='utf-8')
    session = Session({'Status': 0, 'Answer': []})
    monkeypatch.setattr('fxapk.core.registry.discover_enrichers',
                        lambda: [DnsRecordsEnricher(session=session)])
    result = CliRunner().invoke(
        cli.app,
        ['enrich', 'batch', '--targets', str(changed), '--out', str(tmp_path / 'out'),
         '--no-dry-run', '--case-id', 'case-1'],
    )
    summary = json.loads(result.output) if result.output.strip().startswith('{') else {}
    assert result.exit_code == 2
    assert summary.get('blocked') == 'budget_scope_mismatch'
    assert '新的输出目录' in summary.get('error', '')
    assert session.calls == []
    assert _journal(tmp_path).read_bytes() == journal_before
    assert (tmp_path / 'out' / 'enrichment-budget.json').read_bytes() == budget_before

    # Original recheck with original targets remains intact.
    recheck_session = Session({'Status': 0, 'Answer': []})
    code, recheck_summary = _recheck(tmp_path, monkeypatch, recheck_session)
    assert code == 0 and recheck_summary['recheck_planned_pairs'] == 1
    assert recheck_session.calls == []


def test_same_case_changed_providers_refuses_without_network_and_preserves_recheck(
    tmp_path, monkeypatch
):
    from fxapk.enrichers.infrastructure import DnsRecordsEnricher, InternetDbEnricher
    from tests.test_enrichment_repairs import Session

    _seed_failed_first_run(tmp_path, monkeypatch)
    journal_before = _journal(tmp_path).read_bytes()
    budget_before = (tmp_path / 'out' / 'enrichment-budget.json').read_bytes()

    dns_session = Session({'Status': 0, 'Answer': []})
    http_session = Session({'ip': '8.8.8.8', 'ports': []})
    monkeypatch.setattr(
        'fxapk.core.registry.discover_enrichers',
        lambda: [DnsRecordsEnricher(session=dns_session), InternetDbEnricher(session=http_session)],
    )
    from typer.testing import CliRunner
    import json
    from fxapk import cli

    result = CliRunner().invoke(
        cli.app,
        ['enrich', 'batch', '--targets', str(tmp_path / 'targets.txt'),
         '--out', str(tmp_path / 'out'), '--no-dry-run', '--case-id', 'case-1',
         '--providers', 'dns_records,internetdb'],
    )
    summary = json.loads(result.output) if result.output.strip().startswith('{') else {}
    assert result.exit_code == 2
    assert summary.get('blocked') == 'budget_scope_mismatch'
    assert '新的输出目录' in summary.get('error', '')
    assert dns_session.calls == [] and http_session.calls == []
    assert _journal(tmp_path).read_bytes() == journal_before
    assert (tmp_path / 'out' / 'enrichment-budget.json').read_bytes() == budget_before

    recheck_session = Session({'Status': 0, 'Answer': []})
    code, recheck_summary = _recheck(tmp_path, monkeypatch, recheck_session)
    assert code == 0 and recheck_summary['recheck_planned_pairs'] == 1
    assert recheck_session.calls == []


def test_journal_stat_oserror_fails_closed_without_network(tmp_path, monkeypatch):
    from pathlib import Path
    from tests.test_enrichment_repairs import Session

    _seed_failed_first_run(tmp_path, monkeypatch)
    real_stat = Path.stat

    def flaky_stat(self, *args, **kwargs):
        if self.name == recovery.RESERVATIONS_NAME:
            raise PermissionError('synthetic stat failure')
        return real_stat(self, *args, **kwargs)

    monkeypatch.setattr(Path, 'stat', flaky_stat)
    session = Session({'Status': 0, 'Answer': []})
    code, summary = _cli(tmp_path, monkeypatch, recovery_dns(session),
                         '--no-dry-run', '--case-id', 'case-1')
    assert code == 2
    assert summary.get('blocked') == 'reservation_journal_unreadable'
    assert session.calls == []
