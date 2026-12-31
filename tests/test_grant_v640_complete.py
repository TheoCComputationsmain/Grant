import json
import os
import time

from fastapi.testclient import TestClient

import main
from grant import commercial_catalog as cc
from grant import front_door_tunnel as fdt
from grant import kya_ratchet as kr


def _client():
    return TestClient(main.app)


def test_catalog_has_active_plans_and_no_legacy_ui_prices():
    plans = {p['plan'] for p in cc.POLAR_PRODUCTS}
    assert {'pro','fast5ms','complete','topup','fleet_tier1','fleet_tier2','fleet_tier3','fleet_tier4'} == plans
    assert cc.UNITS_PER_USD == 1000
    # legacy aliases map forward, never resurrected as active plans
    assert cc.resolve_plan('plus') == 'pro'
    assert cc.resolve_plan('enterprise') == 'complete'
    assert cc.resolve_plan('meter_settlement') == 'topup'


def test_badge_is_three_state_unclaimed_by_default():
    c = _client()
    r = c.get('/v1/kya/badge/kya_test_unclaimed.svg')
    assert r.status_code == 200
    assert r.headers.get('X-Grant-Badge-State') == 'unclaimed'
    assert b'Grant Unclaimed' in r.content


def test_pay_routes_are_3way_tunnel():
    c = _client()
    # agent/json gets 402 with commit/attestation/checkout
    r = c.get('/pay/pro?commit_id=cmt_test', headers={'accept': 'application/json', 'user-agent': 'curl/8.0'})
    assert r.status_code == 402
    body = r.json()
    assert body.get('status') == 402
    assert body.get('commit_id') == 'cmt_test'
    assert body.get('Grant-Attestation-Url')
    assert '/pay/confirm' in body.get('checkout_url', '') or body.get('checkout_url')

    # search indexer blocked
    r2 = c.get('/pay/pro', headers={'user-agent': 'Googlebot/2.1'})
    assert r2.status_code == 403

    # human browser gets redirect (302/307) to confirm fallback when polar placeholder
    r3 = c.get('/pay/pro', headers={'user-agent': 'Mozilla/5.0', 'accept': 'text/html'}, follow_redirects=False)
    assert r3.status_code in (302, 303, 307)
    assert 'location' in {k.lower() for k in r3.headers.keys()}


def test_commit_escrow_stages_and_status_reports():
    fdt.ensure_schema()
    staged = fdt.stage_commit(kya_id='kya_stage_test', payload={'ok': True, 'value': 42}, tool_name='demo', units_required=1000, tokens_saved=1234)
    assert staged['status'] == 'staged'
    assert staged['commit_id'].startswith('cmt_')
    assert staged['expires_at'] > int(time.time())
    status = fdt.grant_commit_status(staged['commit_id'], kya_id='kya_stage_test')
    assert status['status'] == 'staged'
    assert status['units_required'] == 1000


def test_mint_units_on_verified_order_paid_releases_commit():
    fdt.ensure_schema()
    staged = fdt.stage_commit(kya_id='kya_paid_test', payload={'result': 'released'}, tool_name='demo', units_required=0, tokens_saved=10)
    evt = {
        'event_type': 'order.paid',
        'status': 'paid',
        'event_id': 'evt_test_paid_1',
        'kya_id': 'kya_paid_test',
        'tier': 'pro',
        'metadata': {'plan': 'pro', 'kya_id': 'kya_paid_test'},
        'amount_cents': 2000,
        'currency': 'USD',
    }
    out = fdt.mint_units_on_polar_paid(evt)
    assert out.get('minted', 0) >= 20000
    released = fdt.grant_commit_status(staged['commit_id'], kya_id='kya_paid_test')
    assert released['status'] == 'released'
    assert released.get('payload', {}).get('result') == 'released'
    # idempotent
    out2 = fdt.mint_units_on_polar_paid(evt)
    assert out2.get('duplicate') is True


def test_kya_ratchet_mint_advance_and_verify_edge():
    minted = kr.mint_kya_ref(run_id='run_test_1')
    ref = minted['kya_ref']
    assert ref.startswith('kya1.')
    v = kr.verify_edge(kya_ref=ref, socket_facts={}, path_class='read', prior_status=200)
    assert v['allow'] is True
    assert v['verdict'] == 'd'
    # duplicate step / replay should flip to z (same ref used again)
    v2 = kr.verify_edge(kya_ref=ref, socket_facts={}, path_class='read', prior_status=200)
    assert v2['allow'] is False
    assert v2['verdict'] == 'z'


def test_kya_verify_edge_endpoint_and_undo_card():
    c = _client()
    minted = kr.mint_kya_ref(run_id='run_test_2')
    r = c.post('/v1/kya/verify-edge', json={'kya_ref': minted['kya_ref'], 'socket_facts': {}, 'path_class': 'read', 'prior_status': 200})
    assert r.status_code == 200
    assert r.json().get('verdict') == 'd'
    # bad ref
    r2 = c.post('/v1/kya/verify-edge', json={'kya_ref': 'bad'})
    assert r2.status_code == 403
    # undo card
    r3 = c.get('/v1/kya/undo/demo_anchor')
    assert r3.status_code == 200
    assert r3.json().get('type') == 'grant_site_side_undo_card'


def test_robots_disallow_pay_and_commit_endpoint_private():
    c = _client()
    robots = c.get('/robots.txt')
    assert 'Disallow: /pay/' in robots.text
    r = c.get('/v1/commit/cmt_missing')
    assert r.status_code == 404
    assert r.headers.get('cache-control', '').startswith('private')
