#!/usr/bin/env python3
"""Live lifecycle test of the Case Management tools (s1-secops-mcp 1.6.4 and 1.6.9) against a real console.

Runs the server from this checkout (node index.js) with write enabled and exercises every case tool:
create, list, alerts in and out (including an alert held by another case), update (read-then-write),
triage, notes, tasks, IOCs (created and then deleted), messages, creation rules (create, read,
automatic case from a test alert, update, disable, delete), closing with and without alsoAlerts, and
the read-only refusal. The 1.6.9 block adds empty SITE and ACCOUNT cases, an ACCOUNT case from a site
alert, severityType and grouping, IN_PROGRESS tasks, note edit and delete with mentions, every message
action, file upload, download (original and password ZIP), update and delete, watchers, assets,
the batch case_for_alert, and the new creation rule fields. Every step is written to a JSONL file;
the run continues after a failed step. --new-only runs just the 1.6.9 block.

What it leaves on the tenant: five test alerts, set RESOLVED at the end, and six closed test cases named with
the run tag (alerts and cases cannot be deleted). Creation rules, IOCs, files, notes and tasks it creates are
deleted, and the run fails unless none is left. Cleanup runs in a finally block, so a crash mid-run still removes
the tagged rules and the IOCs made so far and strips and closes the tagged cases. Exit code is 0 only when every
step passed. It needs a scope whose
creation rules are NOT inherited (case_rules shows linked: false); it does not change inheritance.

Credentials: S1_CONSOLE_URL, S1_CONSOLE_API_TOKEN and S1_HEC_INGEST_URL (for uam_ingest_alert), from the
environment or the OS keychain (S1_PROFILE selects the profile), as for the server.
Arguments: --account <accountId> --site <siteId> --user <console user id to assign>.
Usage: python3 tests/case_lifecycle.py --account 123 --site 456 --user 789 [--new-only]
"""
import argparse, base64, datetime, hashlib, json, os, shutil, subprocess, sys, tempfile, time

SRC = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
ap = argparse.ArgumentParser()
ap.add_argument('--account', required=True)
ap.add_argument('--site', required=True)
ap.add_argument('--user', required=True)
ap.add_argument('--new-only', action='store_true', help='run only the 1.6.9 block')
cli = ap.parse_args()
ACCT, SITE, USER = cli.account, cli.site, cli.user


class Mcp:
    def __init__(self, read_only=False):
        env = dict(os.environ)
        env['S1_READ_ONLY'] = 'true' if read_only else 'false'
        self.p = subprocess.Popen(['node', 'index.js'], cwd=SRC, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                                  stderr=subprocess.DEVNULL, env=env, text=True, bufsize=1)
        self.n = 0
        self._rpc('initialize', {'protocolVersion': '2025-06-18', 'capabilities': {}, 'clientInfo': {'name': 'case-live', 'version': '0'}})
        self._send({'jsonrpc': '2.0', 'method': 'notifications/initialized'})

    def _send(self, m):
        self.p.stdin.write(json.dumps(m) + '\n'); self.p.stdin.flush()

    def _rpc(self, method, params):
        self.n += 1
        want = self.n
        self._send({'jsonrpc': '2.0', 'id': want, 'method': method, 'params': params})
        deadline = time.time() + 300
        while time.time() < deadline:
            line = self.p.stdout.readline()
            if not line:
                raise SystemExit('server exited')
            try:
                m = json.loads(line)
            except ValueError:
                continue
            if m.get('id') == want:
                return m
        raise SystemExit(f'no response for {method}')

    def tools(self):
        return self._rpc('tools/list', {})['result']['tools']

    def call(self, tool, args):
        r = self._rpc('tools/call', {'name': tool, 'arguments': args})
        res = r.get('result') or {}
        text = '\n'.join(c.get('text', '') for c in res.get('content', []) if c.get('type') == 'text')
        err = bool(res.get('isError')) or 'error' in r
        if 'error' in r:
            text = json.dumps(r['error'])
        try:
            data = json.loads(text)
        except ValueError:
            data = text
        return (not err), data

    def close(self):
        try:
            self.p.stdin.close(); self.p.terminate()
        except Exception:
            pass


TAG = os.environ.get('TAG') or time.strftime('CMLIFE-%m%d%H%M%S')
WORK = os.path.realpath(tempfile.mkdtemp(prefix='cmlife-'))
os.environ['S1_OUTPUT_DIRS'] = WORK   # case_files reads uploads from and writes downloads to this folder only
OUT = open(os.environ.get('RESULTS', os.path.join(os.getcwd(), f'case_lifecycle_{TAG}.jsonl')), 'a')
m = Mcp()
summary = []


def step(name, tool, args, expect_ok=True, check=None):
    t = time.time()
    ok, d = m.call(tool, args)
    passed = ok == expect_ok
    note = ''
    if passed and check:
        try:
            r = check(d)
            passed = r is not False
            note = '' if r in (None, True, False) else str(r)
        except Exception as e:
            passed, note = False, f'check raised {e!r}'
    OUT.write(json.dumps({'tag': TAG, 'step': name, 'tool': tool, 'args': args, 'ok': ok, 'passed': passed, 's': round(time.time() - t, 1), 'resp': d}) + '\n'); OUT.flush()
    summary.append((name, passed))
    print(f"{'PASS' if passed else 'FAIL'} {name:48s} {note} {json.dumps(d)[:260] if not passed else ''}")
    return d


def ingest(title):
    ok, d = m.call('uam_ingest_alert', {'scope': f'{ACCT}:{SITE}', 'title': title, 'hostname': f'{TAG.lower()}-host',
                                       'filename': 'cmtest.exe', 'description': 'Case tools live test; safe to ignore'})
    return ok


def find_alert(title, tries=30):
    for _ in range(tries):
        ok, d = m.call('uam_list_alerts', {'searchText': title, 'scopeIds': [ACCT], 'first': 5})
        if ok:
            for a in d.get('alerts', []):
                if a.get('name') == title:
                    return a['id']
        time.sleep(5)
    return None


def ids_of(xs, key='id'):
    return {(x.get('user') or x).get(key) if isinstance(x, dict) else x for x in (xs or [])}


def new_169(ids, C1, C2):
    """1.6.9: empty and ACCOUNT cases, severityType, grouping, IN_PROGRESS, note edit/delete, mentions,
    message actions, files, watchers, assets, batch case_for_alert and the new rule fields. Returns the
    case ids it created (for closing)."""
    made = []
    deadline = (datetime.datetime.now(datetime.timezone.utc) + datetime.timedelta(days=1)).strftime('%Y-%m-%dT%H:%M:%S.000Z')

    # Create: empty SITE, empty ACCOUNT with DYNAMIC + grouping, ACCOUNT from a site alert
    e1 = step('169 case_create empty SITE', 'case_create', {'name': f'{TAG} empty site', 'severity': 'LOW', 'scopeIds': [SITE], 'scopeType': 'SITE'},
              check=lambda d: d['caseScopeLevel'] == 'SITE' and d['processingState'] == 'READY' and d['case']['severityType'] == 'STATIC')
    E1 = e1.get('caseId') if isinstance(e1, dict) else None
    e2 = step('169 case_create empty ACCOUNT, DYNAMIC, grouping', 'case_create', {'name': f'{TAG} empty account', 'severity': 'MEDIUM', 'scopeIds': [ACCT], 'scopeType': 'ACCOUNT',
              'severityType': 'DYNAMIC', 'grouping': {'enabled': True, 'properties': ['ASSET_NAME', 'FILE_HASH'], 'deadline': deadline, 'lookbackMinutes': 60}},
              check=lambda d: d['caseScopeLevel'] == 'ACCOUNT' and d['case']['severityType'] == 'DYNAMIC' and d['case']['groupingConfig']['autoGroupingEnabled']
              and set(d['case']['groupingConfig']['autoGroupingProperties']) == {'ASSET_NAME', 'FILE_HASH'} and d['case']['groupingConfig']['groupingLookbackPeriodMinutes'] == 60)
    E2 = e2.get('caseId') if isinstance(e2, dict) else None
    e3 = step('169 case_create ACCOUNT from a site alert', 'case_create', {'name': f'{TAG} account case', 'severity': 'LOW', 'alertIds': [ids['a5']], 'scopeIds': [ACCT], 'scopeType': 'ACCOUNT'},
              check=lambda d: d['caseScopeLevel'] == 'ACCOUNT' and d['case']['alertIds'] == [ids['a5']])
    E3 = e3.get('caseId') if isinstance(e3, dict) else None
    made += [x for x in (E1, E2, E3) if x]
    step('169 case_create no alerts and no scope refused', 'case_create', {'name': 'x', 'severity': 'LOW'}, expect_ok=False)
    step('169 case_create grouping without deadline refused', 'case_create', {'name': 'x', 'severity': 'LOW', 'scopeIds': [SITE], 'scopeType': 'SITE',
         'grouping': {'enabled': True, 'properties': ['ASSET']}}, expect_ok=False)

    # Update: severityType and grouping; an update that omits them keeps them
    step('169 case_update severityType DYNAMIC + grouping', 'case_update', {'caseId': E1, 'severityType': 'DYNAMIC',
         'grouping': {'enabled': True, 'properties': ['IP_ADDRESS'], 'deadline': deadline}},
         check=lambda d: d['after']['severityType'] == 'DYNAMIC' and d['after']['groupingConfig']['autoGroupingEnabled'])
    step('169 case_update rename keeps severityType + grouping', 'case_update', {'caseId': E1, 'name': f'{TAG} empty site renamed'},
         check=lambda d: d['after']['severityType'] == 'DYNAMIC' and d['after']['groupingConfig']['autoGroupingEnabled']
         and d['after']['groupingConfig']['autoGroupingProperties'] == ['IP_ADDRESS'])
    step('169 case_update STATIC without a severity refused', 'case_update', {'caseId': E1, 'severityType': 'STATIC'}, expect_ok=False)
    step('169 case_update grouping off, STATIC LOW', 'case_update', {'caseId': E1, 'severityType': 'STATIC', 'severity': 'LOW', 'grouping': {'enabled': False}},
         check=lambda d: d['after']['severityType'] == 'STATIC' and d['after']['severity'] == 'LOW' and not d['after']['groupingConfig']['autoGroupingEnabled'])

    # Tasks: IN_PROGRESS
    t = step('169 case_task create IN_PROGRESS', 'case_task', {'action': 'create', 'caseId': E1, 'name': f'{TAG} in progress'},
             check=lambda d: d['task']['status'] == 'TO_DO')
    TID = t['task']['id'] if isinstance(t, dict) and t.get('task') else 'x'
    step('169 case_task update IN_PROGRESS', 'case_task', {'action': 'update', 'caseId': E1, 'taskId': TID, 'status': 'IN_PROGRESS'},
         check=lambda d: d['after']['status'] == 'IN_PROGRESS')
    t2 = step('169 case_task create with IN_PROGRESS', 'case_task', {'action': 'create', 'caseId': E1, 'name': f'{TAG} started', 'status': 'IN_PROGRESS'},
              check=lambda d: d['task']['status'] == 'IN_PROGRESS')
    for x in (TID, t2['task']['id'] if isinstance(t2, dict) and t2.get('task') else 'x'):
        step('169 case_task delete', 'case_task', {'action': 'delete', 'taskId': x}, check=lambda d: d['deleted'])

    # Notes: mention, edit, delete
    n = step('169 case_add_note with mention', 'case_add_note', {'caseId': E1, 'note': f'{TAG} please review', 'mentionUserIds': [USER]},
             check=lambda d: d['noteId'] and d['mentions'] == 1)
    NID = n.get('noteId') if isinstance(n, dict) else 'x'

    def note_check(d):
        html = next((x['contentHtml'] for x in d['notes'] if x['id'] == NID), '')
        return f'data-user-id="{USER}"' in html and '>@user<' not in html
    step('169 case_get: note keeps the mention (named)', 'case_get', {'caseId': E1}, check=note_check)
    step('169 case_add_note update', 'case_add_note', {'action': 'update', 'caseId': E1, 'noteId': NID, 'note': f'{TAG} reviewed'}, check=lambda d: d['updated'])
    step('169 case_add_note delete', 'case_add_note', {'action': 'delete', 'caseId': E1, 'noteId': NID}, check=lambda d: d['deleted'])

    # Messages
    m1 = step('169 message post with mention', 'case_post_message', {'caseId': E1, 'message': f'{TAG} rich message', 'mentionUserIds': [USER]},
              check=lambda d: d['messageId'] and d['mentions'] == 1)
    M1 = m1.get('messageId') if isinstance(m1, dict) else 'x'
    m2 = step('169 message reply', 'case_post_message', {'caseId': E1, 'message': f'{TAG} reply', 'parentId': M1}, check=lambda d: d['parentId'] == M1)
    M2 = m2.get('messageId') if isinstance(m2, dict) else 'x'
    step('169 message edit (html)', 'case_post_message', {'action': 'edit', 'messageId': M1, 'html': f'<p>{TAG} <strong>edited</strong></p>'},
         check=lambda d: d['edited'] and 'edited' in d['message']['contentHtml'])
    step('169 message pin', 'case_post_message', {'action': 'pin', 'messageId': M1}, check=lambda d: d['pinned'])
    step('169 message pinned list', 'case_post_message', {'action': 'pinned', 'caseId': E1}, check=lambda d: M1 in ids_of(d['pinned']))
    step('169 case_get shows the pin', 'case_get', {'caseId': E1}, check=lambda d: M1 in ids_of(d['pinnedMessages']))
    step('169 message unpin', 'case_post_message', {'action': 'unpin', 'messageId': M1}, check=lambda d: d['unpinned'] and not d['pin'])
    step('169 message react', 'case_post_message', {'action': 'react', 'messageId': M1, 'reaction': 'thumbs_up'}, check=lambda d: any(r['type'] == 'thumbs_up' for r in d['reactions']))
    step('169 message unreact', 'case_post_message', {'action': 'unreact', 'messageId': M1, 'reaction': 'thumbs_up'}, check=lambda d: d['reactions'] == [])
    step('169 message thread', 'case_post_message', {'action': 'thread', 'messageId': M1}, check=lambda d: M2 in ids_of(d['replies']))
    step('169 message search', 'case_post_message', {'action': 'search', 'caseId': E1, 'query': 'reply'}, check=lambda d: M2 in ids_of(d['messages']))
    step('169 message delete', 'case_post_message', {'action': 'delete', 'messageId': M2}, check=lambda d: d['deleted'])
    step('169 message bad reaction refused', 'case_post_message', {'action': 'react', 'messageId': M1, 'reaction': 'x") { id }'}, expect_ok=False)

    # Files
    body = f'{TAG} evidence\n'.encode() * 20
    src = os.path.join(WORK, 'evidence.txt')
    with open(src, 'wb') as fh:
        fh.write(body)
    f1 = step('169 file upload (path)', 'case_files', {'action': 'upload', 'caseId': E1, 'path': src, 'description': f'{TAG} upload'},
              check=lambda d: d['file']['status'] == 'AVAILABLE' and d['sha256'] == hashlib.sha256(body).hexdigest())
    F1 = (f1.get('file') or {}).get('id') if isinstance(f1, dict) else None
    f2 = step('169 file upload (base64)', 'case_files', {'action': 'upload', 'caseId': E1, 'fileName': 'iocs.json', 'content': base64.b64encode(b'{"ok": true}').decode()},
              check=lambda d: d['file']['status'] == 'AVAILABLE' and d['file']['mimeType'] == 'application/json')
    F2 = (f2.get('file') or {}).get('id') if isinstance(f2, dict) else None
    step('169 file upload refuses an unlisted type', 'case_files', {'action': 'upload', 'caseId': E1, 'fileName': 'x.svg', 'content': base64.b64encode(b'<svg/>').decode()}, expect_ok=False)
    step('169 file upload refuses a path outside the output folders', 'case_files', {'action': 'upload', 'caseId': E1, 'path': '/etc/hosts'}, expect_ok=False)
    step('169 file list', 'case_files', {'action': 'list', 'caseId': E1}, check=lambda d: {F1, F2} <= ids_of(d['files']))
    step('169 file update', 'case_files', {'action': 'update', 'fileId': F1, 'description': f'{TAG} updated', 'markedAsDangerous': True},
         check=lambda d: d['file']['description'] == f'{TAG} updated' and d['file']['markedAsDangerous'] is True)
    out1 = os.path.join(WORK, 'original.txt')
    step('169 file download ORIGINAL', 'case_files', {'action': 'download', 'fileId': F1, 'format': 'ORIGINAL', 'outputFile': out1},
         check=lambda d: d['sha256'] == hashlib.sha256(body).hexdigest())
    out2 = os.path.join(WORK, 'evidence.zip')

    def zip_check(d):
        if 'sentinel' not in d.get('note', ''):
            return False
        r = subprocess.run(['bsdtar', '--passphrase', 'sentinel', '-xOf', out2], capture_output=True)
        return r.returncode == 0 and r.stdout == body
    step('169 file download PASSWORD_ZIP opens with sentinel', 'case_files', {'action': 'download', 'fileId': F1, 'outputFile': out2}, check=zip_check)
    step('169 message with an attached file', 'case_post_message', {'caseId': E1, 'message': f'{TAG} see file', 'fileIds': [F2]},
         check=lambda d: F2 in ids_of(d['files']))
    step('169 case_get lists the files', 'case_get', {'caseId': E1}, check=lambda d: F1 in ids_of(d['files']) and d['fileTotal'] >= 2)
    for fid in (F1, F2):
        step('169 file delete', 'case_files', {'action': 'delete', 'fileId': fid}, check=lambda d: d['deleted'])
    step('169 file list after delete', 'case_files', {'action': 'list', 'caseId': E1}, check=lambda d: not ({F1, F2} & ids_of([f for f in d['files'] if f.get('status') != 'DELETED'])))

    # Watchers
    step('169 watchers list', 'case_watchers', {'action': 'list', 'caseId': E1}, check=lambda d: isinstance(d['watchers'], list))
    step('169 watchers unwatch (self)', 'case_watchers', {'action': 'unwatch', 'caseId': E1}, check=lambda d: d['unwatched'] and d['after'] <= d['before'])
    step('169 watchers watch (self)', 'case_watchers', {'action': 'watch', 'caseId': E1}, check=lambda d: d['watching'] and d['after'] >= 1)
    step('169 watchers add user', 'case_watchers', {'action': 'add', 'caseId': E1, 'userIds': [USER]}, check=lambda d: USER in ids_of(d['watchers']))
    step('169 watchers remove user', 'case_watchers', {'action': 'remove', 'caseId': E1, 'userIds': [USER]}, check=lambda d: USER not in ids_of(d['watchers']))

    # Assets
    ok, ad = m.call('s1_api_get', {'path': '/web/api/v2.1/xdr/assets/surface/endpoint', 'params': {'accountIds': ACCT, 'limit': 1}})
    asset = ((ad.get('data') or [{}])[0].get('id')) if ok and isinstance(ad, dict) else None
    summary.append(('169 setup: one inventory asset', bool(asset)))
    if asset:
        # The ACCOUNT case: an account asset may sit on another site than the lab site.
        step('169 assets add', 'case_assets', {'action': 'add', 'caseId': E2, 'assetIds': [asset]}, check=lambda d: d['verified'] and d['assetCount'] >= 1)
        step('169 assets remove', 'case_assets', {'action': 'remove', 'caseId': E2, 'assetIds': [asset]}, check=lambda d: d['verified'] and d['assetCount'] == 0)

    # Batch case_for_alert, case_get new fields
    step('169 case_for_alert batch', 'case_for_alert', {'alertIds': [ids['a1'], ids['a3'], ids['a5']], 'scopeIds': [ACCT]},
         check=lambda d: {x['alertId']: (x['case'] or {}).get('id') for x in d['alerts']} == {ids['a1']: C1, ids['a3']: C2, ids['a5']: E3} and d['inNoCase'] == 0)
    step('169 case_get new fields', 'case_get', {'caseId': E2},
         check=lambda d: d['case']['caseScopeLevel'] == 'ACCOUNT' and d['case']['severityType'] == 'DYNAMIC' and d['case']['groupingConfig']['autoGroupingEnabled']
         and 'files' in d and 'pinnedMessages' in d)

    # Creation rule: severityType, caseTypes, default assignee, lookback
    r = step('169 rule create (new fields, disabled)', 'case_rule_apply', {'action': 'create', 'scopeIds': [ACCT], 'name': f'{TAG} rule 169', 'severity': 'LOW', 'enabled': False,
             'severityType': 'DYNAMIC', 'caseTypes': ['Investigation'], 'defaultAssigneeUserId': USER,
             'grouping': {'properties': ['ASSET'], 'windowMinutes': 60, 'lookbackMinutes': 30},
             'expression': {'match': 'all', 'conditions': [{'property': 'ALERT_NAME', 'operation': 'CONTAINS', 'value': f'{TAG} never'}]}},
             check=lambda d: d['rule']['severityType'] == 'DYNAMIC' and d['rule']['caseTypes'] == ['Investigation']
             and d['rule']['defaultAssignee']['id'] == USER and d['rule']['groupingConfig']['groupingLookbackPeriodMinutes'] == 30)
    RID = r.get('ruleId') if isinstance(r, dict) else None
    if RID:
        step('169 rule update keeps assignee + types', 'case_rule_apply', {'action': 'update', 'scopeIds': [ACCT], 'ruleId': RID, 'description': f'{TAG} updated'},
             check=lambda d: d['after']['description'] == f'{TAG} updated' and d['after']['defaultAssignee']['id'] == USER and d['after']['caseTypes'] == ['Investigation']
             and d['after']['severityType'] == 'DYNAMIC' and d['after']['groupingConfig']['groupingLookbackPeriodMinutes'] == 30)
        step('169 rule STATIC without a severity refused', 'case_rule_apply', {'action': 'update', 'scopeIds': [ACCT], 'ruleId': RID, 'severityType': 'STATIC'}, expect_ok=False)
        step('169 rule clear default assignee, STATIC HIGH', 'case_rule_apply', {'action': 'update', 'scopeIds': [ACCT], 'ruleId': RID, 'clearDefaultAssignee': True, 'severityType': 'STATIC', 'severity': 'HIGH'},
             check=lambda d: d['after']['defaultAssignee'] is None and d['after']['severityType'] == 'STATIC' and d['after']['severity'] == 'HIGH')
        step('169 rule delete', 'case_rule_apply', {'action': 'delete', 'scopeIds': [ACCT], 'ruleId': RID}, check=lambda d: d['deleted'])
    return made


def strip(case_ids):
    """Delete the notes, tasks and files on the test cases (cases themselves cannot be deleted)."""
    for cid in [x for x in case_ids if x]:
        ok, d = m.call('case_get', {'caseId': cid, 'maxItems': 100})
        if not ok:
            summary.append((f'strip: read case', False)); continue
        for n in d.get('notes') or []:
            step('cleanup: delete note', 'case_add_note', {'action': 'delete', 'caseId': cid, 'noteId': n['id']}, check=lambda r: r['deleted'])
        for t in d.get('tasks') or []:
            step('cleanup: delete task', 'case_task', {'action': 'delete', 'taskId': t['id']}, check=lambda r: r['deleted'])
        for f in d.get('files') or []:
            if f.get('status') != 'DELETED':
                step('cleanup: delete file', 'case_files', {'action': 'delete', 'fileId': f['id']}, check=lambda r: r['deleted'])


def leftovers():
    """Tagged objects still on the tenant: open cases, creation rules, and notes, tasks or files on the cases."""
    ok, d = m.call('case_list', {'scopeIds': [ACCT], 'name': TAG, 'first': 50, 'includeClosed': True})
    cases = d.get('cases', []) if ok else []
    open_cases = [c['id'] for c in cases if c.get('status') != 'CLOSED'] if ok else ['?']
    left = 0
    for c in cases:
        ok, g = m.call('case_get', {'caseId': c['id'], 'maxItems': 100})
        left += len(g.get('notes') or []) + len(g.get('tasks') or []) + len([f for f in g.get('files') or [] if f.get('status') != 'DELETED']) if ok else 1
    ok, r = m.call('case_rules', {'scopeIds': [ACCT]})
    rules = [x['id'] for x in (r.get('rules') or []) if TAG in (x.get('name') or '')] if ok else ['?']
    return open_cases, rules, left


def ioc_count(uuids):
    """How many of these IOC ids are still on the account; -1 when the read fails."""
    if not uuids:
        return 0
    ok, d = m.call('s1_api_get', {'path': '/web/api/v2.1/threat-intelligence/iocs', 'params': {'uuids': ','.join(uuids), 'accountIds': ACCT, 'limit': 100}})
    return len(d.get('data') or []) if ok and isinstance(d, dict) else -1


def delete_iocs():
    if created:
        ok, _ = m.call('s1_api_delete', {'path': '/web/api/v2.1/threat-intelligence/iocs', 'body': {'filter': {'uuids': created, 'accountIds': [ACCT]}}})
        print('delete IOCs', ok)


def sweep():
    """After a crash: delete the tagged creation rules and the IOCs made so far, strip and close the tagged cases.
    A fresh server is started, since the crash may have been the server exiting."""
    global m
    m.close()
    m = Mcp()
    ok, r = m.call('case_rules', {'scopeIds': [ACCT]})
    for x in (r.get('rules') or []) if ok and isinstance(r, dict) else []:
        if TAG in (x.get('name') or ''):
            m.call('case_rule_apply', {'action': 'disable', 'scopeIds': [ACCT], 'ruleId': x['id']})
            step('cleanup: delete tagged rule', 'case_rule_apply', {'action': 'delete', 'scopeIds': [ACCT], 'ruleId': x['id']}, check=lambda d: d['deleted'])
    ok, d = m.call('case_list', {'scopeIds': [ACCT], 'name': TAG, 'first': 50, 'includeClosed': True})
    cases = d.get('cases', []) if ok and isinstance(d, dict) else []
    strip([c['id'] for c in cases])
    still_open = [c['id'] for c in cases if c.get('status') != 'CLOSED']
    if still_open:
        step('cleanup: close tagged cases', 'case_triage', {'caseIds': still_open, 'status': 'CLOSED', 'closingReason': 'Test', 'closingNote': f'{TAG} live test cleanup'},
             check=lambda d: all(c['after']['status'] == 'CLOSED' for c in d['cases']))
    delete_iocs()


def resolve_alerts(alert_ids):
    """Test alerts cannot be deleted: set them RESOLVED and return the ids not RESOLVED on read-back."""
    for aid in alert_ids:
        m.call('uam_set_status', {'alertId': aid, 'status': 'RESOLVED'})
    left = list(alert_ids)
    for _ in range(12):
        nxt = []
        for aid in left:
            ok, d = m.call('uam_get_alert', {'alertId': aid})
            if not (ok and isinstance(d, dict) and (d.get('status') or (d.get('alert') or {}).get('status')) == 'RESOLVED'):
                nxt.append(aid)
        left = nxt
        if not left:
            break
        time.sleep(5)
    return left


def finish():
    print(f"\n{sum(p for _, p in summary)}/{len(summary)} passed; TAG {TAG}; cases {C1} {C2} {AUTO}")
    for n, p in summary:
        if not p:
            print('  FAILED:', n)
    sys.exit(0 if all(p for _, p in summary) else 1)


# Created objects, kept here so the finally block can remove them after a crash.
created, C1, C2, AUTO, made, ids, a4 = [], None, None, None, [], {}, None
finished, crash = False, None
try:
    print('TAG', TAG)
    titles = {k: f'{TAG} {k}' for k in ('a1', 'a2', 'a3', 'a4', 'a5')}
    for k in ('a1', 'a2', 'a3', 'a5'):
        ingest(titles[k])
    for k in ('a1', 'a2', 'a3', 'a5'):
        ids[k] = find_alert(titles[k])
    print('alerts', ids)
    if not all(ids.values()):
        sys.exit('alerts did not appear')

    if cli.new_only:
        c1 = step('case_create c1 (a1)', 'case_create', {'name': f'{TAG} case one', 'alertIds': [ids['a1']], 'severity': 'LOW'}, check=lambda d: d['processingState'] == 'READY')
        c2 = step('case_create c2 (a3)', 'case_create', {'name': f'{TAG} case two', 'alertIds': [ids['a3']], 'severity': 'LOW'}, check=lambda d: d['processingState'] == 'READY')
        C1, C2 = (c1 or {}).get('caseId'), (c2 or {}).get('caseId')
        made = new_169(ids, C1, C2)
        strip([C1, C2] + made)
        step('close all test cases', 'case_triage', {'caseIds': [x for x in [C1, C2] + made if x], 'status': 'CLOSED', 'closingReason': 'Test', 'closingNote': f'{TAG} live test'},
             check=lambda d: all(c['after']['status'] == 'CLOSED' for c in d['cases']))
        created, AUTO = [], None

    if not cli.new_only:
        # Reads
        step('case_for_alert: none yet', 'case_for_alert', {'alertId': ids['a1']}, check=lambda d: d['case'] is None)

        # Create
        c1 = step('case_create c1 (a1, types, assignee)', 'case_create', {'name': f'{TAG} case one', 'alertIds': [ids['a1']], 'severity': 'MEDIUM',
                  'caseTypes': ['Investigation', f'  {TAG} custom '], 'assigneeUserId': USER},
                  check=lambda d: d['processingState'] == 'READY' and d['case']['alertIds'] == [ids['a1']] and d['scope']['scopeType'] == 'SITE')
        C1 = c1.get('caseId') if isinstance(c1, dict) else None
        c2 = step('case_create c2 (a3)', 'case_create', {'name': f'{TAG} case two', 'alertIds': [ids['a3']], 'severity': 'LOW'},
                  check=lambda d: d['processingState'] == 'READY')
        C2 = c2.get('caseId') if isinstance(c2, dict) else None
        step('case_create refuses 6 case types', 'case_create', {'name': 'x', 'alertIds': [ids['a2']], 'severity': 'LOW', 'caseTypes': list('abcdef')}, expect_ok=False)

        step('case_for_alert: a1 -> c1', 'case_for_alert', {'alertId': ids['a1']}, check=lambda d: d['case']['id'] == C1)
        step('case_list by name', 'case_list', {'scopeIds': [ACCT], 'name': TAG, 'first': 10}, check=lambda d: {C1, C2} <= {x['id'] for x in d['cases']})
        step('case_list by assignee', 'case_list', {'scopeIds': [ACCT], 'assigneeUserId': USER, 'first': 10}, check=lambda d: C1 in {x['id'] for x in d['cases']})
        step('case_list by case type', 'case_list', {'scopeIds': [ACCT], 'caseTypes': ['Investigation'], 'first': 50}, check=lambda d: C1 in {x['id'] for x in d['cases']})

        # Alerts
        step('case_alerts add a2 -> added', 'case_alerts', {'action': 'add', 'caseId': C1, 'alertIds': [ids['a2']]}, check=lambda d: d['added'] == [ids['a2']])
        step('case_alerts add a3 (in c2) -> notAdded', 'case_alerts', {'action': 'add', 'caseId': C1, 'alertIds': [ids['a3']]},
             check=lambda d: d['added'] == [] and d['notAdded'][0]['inCase']['id'] == C2)

        # Update
        step('case_update rename + types, assignee kept', 'case_update', {'caseId': C1, 'name': f'{TAG} case one renamed', 'caseTypes': ['Incident', f'{TAG} custom']},
             check=lambda d: d['after']['assignee'] and d['after']['assignee']['id'] == USER and d['after']['name'].endswith('renamed'))
        step('case_update unassign', 'case_update', {'caseId': C1, 'unassign': True}, check=lambda d: d['after']['assignee'] is None)
        step('case_update status RESOLVED + verdict', 'case_update', {'caseId': C1, 'status': 'RESOLVED', 'analystVerdict': 'TRUE_POSITIVE_BENIGN'},
             check=lambda d: d['after']['status'] == 'RESOLVED')
        step('case_update refuses CLOSED', 'case_update', {'caseId': C1, 'status': 'CLOSED'}, expect_ok=False)

        # Triage
        step('case_triage c1+c2 IN_PROGRESS HIGH verdict assign', 'case_triage', {'caseIds': [C1, C2], 'status': 'IN_PROGRESS', 'severity': 'HIGH',
             'analystVerdict': 'TRUE_POSITIVE_MALWARE', 'assigneeUserId': USER},
             check=lambda d: all(c['after']['status'] == 'IN_PROGRESS' and c['after']['severity'] == 'HIGH' for c in d['cases']) and 'alerts' not in d)

        # Notes, tasks, messages
        note = f'{TAG} finding: VT 0/94 on 203.0.113.9 (documentation range, no reputation data).\n\nNext: <check> host & "proxy" logs.'
        step('case_add_note (special chars, paragraphs)', 'case_add_note', {'caseId': C1, 'note': note}, check=lambda d: d['noteId'])
        t = step('case_task create', 'case_task', {'action': 'create', 'caseId': C1, 'name': f'{TAG} collect triage package', 'assigneeUserId': USER, 'dueDate': '2026-12-15'},
                 check=lambda d: d['task']['status'] == 'TO_DO')
        TID = t['task']['id'] if isinstance(t, dict) and t.get('task') else None
        step('case_task update DONE (keeps name, due)', 'case_task', {'action': 'update', 'caseId': C1, 'taskId': TID, 'status': 'DONE'},
             check=lambda d: d['after']['status'] == 'DONE' and d['after']['name'] == d['before']['name'] and str(d['after'].get('dueDate', ''))[:10] == '2026-12-15')
        t2 = step('case_task create DONE', 'case_task', {'action': 'create', 'caseId': C1, 'name': f'{TAG} temp', 'status': 'DONE'}, check=lambda d: d['task']['status'] == 'DONE')
        step('case_task delete', 'case_task', {'action': 'delete', 'taskId': t2['task']['id'] if isinstance(t2, dict) and t2.get('task') else 'x'}, check=lambda d: d['deleted'])
        msg = step('case_post_message', 'case_post_message', {'caseId': C1, 'message': f'{TAG}: containment done, 1 host isolated'}, check=lambda d: d['messageId'])
        step('case_post_message reply', 'case_post_message', {'caseId': C1, 'message': f'{TAG}: ack', 'parentId': msg.get('messageId') if isinstance(msg, dict) else None}, check=lambda d: d['messageId'])

        # IOCs
        iocs = step('case_iocs link createMissing', 'case_iocs', {'action': 'link', 'caseId': C1, 'createMissing': True, 'validDays': 2,
                    'iocs': [{'type': 'IPV4', 'value': '203.0.113.29'}, {'type': 'DNS', 'value': f'{TAG.lower()}.example'}]},
                    check=lambda d: len(d['created']) == 2 and len(d['caseIocs']) >= 2)
        created = [x['ioCId'] for x in iocs.get('created', [])] if isinstance(iocs, dict) else []
        step('case_iocs link refuses missing id without createMissing', 'case_iocs', {'action': 'link', 'caseId': C1, 'iocs': [{'type': 'IPV4', 'value': '203.0.113.30'}]}, expect_ok=False)
        if created:
            step('case_iocs relink (idempotent)', 'case_iocs', {'action': 'link', 'caseId': C1, 'iocs': [{'ioCId': created[0], 'type': 'IPV4', 'value': '203.0.113.29'}]})
            step('case_iocs unlink one', 'case_iocs', {'action': 'unlink', 'caseId': C1, 'ioCIds': [created[1]]}, check=lambda d: all(i['ioCId'] != created[1] for i in d['remaining']))

        # Full read
        step('case_get with alerts', 'case_get', {'caseId': C1, 'includeAlerts': True},
             check=lambda d: len(d['case']['alertIds']) == 2 and len(d['alerts']) == 2 and d['notes'] and d['tasks'] and d['messages'] and d['iocs'])

        made = new_169(ids, C1, C2)

        step('case_alerts remove a2', 'case_alerts', {'action': 'remove', 'caseId': C1, 'alertIds': [ids['a2']]}, check=lambda d: d['removed'] == [ids['a2']])

        # Rules
        step('case_rules list (unlinked)', 'case_rules', {'scopeIds': [ACCT]}, check=lambda d: d['linked'] is False)
        step('case_rules_scope needs confirm', 'case_rules_scope', {'linked': False, 'confirm': False, 'scopeIds': [ACCT]}, expect_ok=False)
        step('case_rules_scope already unlinked -> no change', 'case_rules_scope', {'linked': False, 'confirm': True, 'scopeIds': [ACCT]}, check=lambda d: d['changed'] is False)
        step('case_rule_apply bad expression refused', 'case_rule_apply', {'action': 'create', 'scopeIds': [ACCT], 'name': f'{TAG} bad', 'severity': 'LOW',
             'expression': {'conditions': [{'property': 'ALERT_SEVERITY', 'operation': 'CONTAINS', 'value': 'x'}]}}, expect_ok=False)
        r = step('case_rule_apply create (enabled, rank 1)', 'case_rule_apply', {'action': 'create', 'scopeIds': [ACCT], 'name': f'{TAG} rule', 'severity': 'HIGH',
                 'enabled': True, 'rank': 1, 'caseScopeLevel': 'SITE', 'defaultTasks': [f'{TAG} isolate asset', f'{TAG} find patient zero'],
                 'grouping': {'properties': ['ASSET_NAME'], 'windowMinutes': 60},
                 'expression': {'match': 'all', 'conditions': [{'property': 'ALERT_NAME', 'operation': 'CONTAINS', 'value': f'{TAG} a4'}]}},
                 check=lambda d: d['rule']['enabled'] and len(d['rule']['defaultTasks']) == 2)
        RID = r.get('ruleId') if isinstance(r, dict) else None
        step('case_rules get rule', 'case_rules', {'scopeIds': [ACCT], 'ruleId': RID}, check=lambda d: d['rule']['name'] == f'{TAG} rule')
        ingest(titles['a4'])
        a4 = find_alert(titles['a4'])
        auto = None
        for _ in range(24):
            ok, d = m.call('case_list', {'scopeIds': [ACCT], 'creationRuleId': RID, 'first': 5})
            if ok and d['cases']:
                auto = d['cases'][0]; break
            time.sleep(5)
        summary.append(('auto case from rule', bool(auto)))
        print(f"{'PASS' if auto else 'FAIL'} auto case from rule {auto['name'] if auto else ''}")
        AUTO = auto['id'] if auto else None
        if AUTO:
            step('auto case has rule tasks + alert', 'case_get', {'caseId': AUTO}, check=lambda d: a4 in d['case']['alertIds'] and len(d['tasks']) == 2)
        step('case_rule_apply update severity (grouping kept)', 'case_rule_apply', {'action': 'update', 'scopeIds': [ACCT], 'ruleId': RID, 'severity': 'MEDIUM'},
             check=lambda d: d['after']['severity'] == 'MEDIUM' and d['after']['groupingConfig']['autoGroupingEnabled'] and len(d['after']['defaultTasks']) == 2)
        step('case_rule_apply disable', 'case_rule_apply', {'action': 'disable', 'scopeIds': [ACCT], 'ruleId': RID}, check=lambda d: d['enabled'] is False)
        step('case_rule_apply delete', 'case_rule_apply', {'action': 'delete', 'scopeIds': [ACCT], 'ruleId': RID}, check=lambda d: d['deleted'])

        # Close everything; c1 with alsoAlerts
        strip([C1, C2, AUTO] + made)
        step('case_triage CLOSED needs reason', 'case_triage', {'caseIds': [C1], 'status': 'CLOSED'}, expect_ok=False)
        step('case_triage close c1 alsoAlerts', 'case_triage', {'caseIds': [C1], 'status': 'CLOSED', 'closingReason': 'Test', 'closingNote': f'{TAG} case tools live test',
             'analystVerdict': 'FALSE_POSITIVE_BENIGN', 'alsoAlerts': True},
             check=lambda d: d['cases'][0]['after']['status'] == 'CLOSED' and all(x.get('status') in ('applied', 'already_set', 'scheduled') and x.get('verdict') in ('applied', 'already_set', 'scheduled') for x in d['alerts']))
        step('alert a1 now RESOLVED', 'uam_get_alert', {'alertId': ids['a1']}, check=lambda d: (d.get('status') or d.get('alert', {}).get('status')) == 'RESOLVED')
        others = [x for x in [C2, AUTO] + made if x]
        step('case_triage close c2 + auto (alerts untouched)', 'case_triage', {'caseIds': others, 'status': 'CLOSED', 'closingReason': 'Test', 'closingNote': f'{TAG} live test'},
             check=lambda d: all(c['after']['status'] == 'CLOSED' for c in d['cases']) and 'alerts' not in d)
        step('alert a3 still NEW', 'uam_get_alert', {'alertId': ids['a3']}, check=lambda d: (d.get('status') or d.get('alert', {}).get('status')) == 'NEW')
        step('case_update on CLOSED needs a status', 'case_update', {'caseId': C2, 'name': 'x'}, expect_ok=False)

        # Cleanup: created IOCs. The count before the delete proves the read-back filter finds them.
        if created:
            summary.append(('cleanup: created IOCs found by the read-back before delete', ioc_count(created) == len(created)))
            delete_iocs()
    finished = True
except BaseException as e:   # SystemExit and KeyboardInterrupt too: cleanup must still run
    crash = e
    summary.append(('harness: run completed without an exception', False))
    print(f'FAIL harness error: {e!r}'[:300])
finally:
    if not finished:
        sweep()
    open_cases, rules, left = leftovers()
    iocs_left = ioc_count(created)
    summary.append(('cleanup: no open tagged case, no tagged rule, no note, task or file left', not open_cases and not rules and not left))
    if created:
        summary.append(('cleanup: created IOCs deleted (read-back)', iocs_left == 0))
    print('leftover open cases:', len(open_cases), '| leftover rules:', len(rules), '| leftover notes, tasks, files:', left, '| leftover IOCs:', iocs_left)
    # Known ids plus any tagged alert found by name, so alerts ingested before a crash are resolved too.
    ok, d = m.call('uam_list_alerts', {'searchText': TAG, 'scopeIds': [ACCT], 'first': 20})
    tagged = [a['id'] for a in (d.get('alerts') or []) if TAG in (a.get('name') or '')] if ok and isinstance(d, dict) else []
    test_alerts = sorted({x for x in list(ids.values()) + [a4] + tagged if x})
    if test_alerts:
        unresolved = resolve_alerts(test_alerts)
        summary.append(('cleanup: test alerts RESOLVED (read-back)', not unresolved))
        print('test alerts:', len(test_alerts), '| not resolved:', len(unresolved))
    m.close()
if crash is not None:
    finish()

# Read-only refusal
ro = Mcp(read_only=True)
ok, d = ro.call('case_add_note', {'caseId': C1 or 'x', 'note': 'n'})
summary.append(('read-only refuses case_add_note', (not ok) and 'read-only mode' in str(d)))
ok2, d2 = ro.call('case_get', {'caseId': C1})
summary.append(('read-only allows case_get', ok2))
# 1.6.9: write actions refused, read actions of the same tools allowed
X = C1 or 'x'
for label, tool, args, want in [
    ('case_files upload', 'case_files', {'action': 'upload', 'caseId': X, 'fileName': 'a.txt', 'content': 'eA=='}, 'refused'),
    ('case_files update', 'case_files', {'action': 'update', 'fileId': 'x', 'description': 'd'}, 'refused'),
    ('case_files delete', 'case_files', {'action': 'delete', 'fileId': 'x'}, 'refused'),
    ('case_files list', 'case_files', {'action': 'list', 'caseId': X}, 'allowed'),
    ('case_files download', 'case_files', {'action': 'download', 'fileId': 'x', 'outputFile': os.path.join(WORK, 'ro.bin')}, 'allowed'),
    ('case_watchers add', 'case_watchers', {'action': 'add', 'caseId': X, 'userIds': [USER]}, 'refused'),
    ('case_watchers watch', 'case_watchers', {'action': 'watch', 'caseId': X}, 'refused'),
    ('case_watchers list', 'case_watchers', {'action': 'list', 'caseId': X}, 'allowed'),
    ('case_assets add', 'case_assets', {'action': 'add', 'caseId': X, 'assetIds': ['x']}, 'refused'),
    ('case_post_message post', 'case_post_message', {'caseId': X, 'message': 'm'}, 'refused'),
    ('case_post_message pin', 'case_post_message', {'action': 'pin', 'messageId': 'x'}, 'refused'),
    ('case_post_message react', 'case_post_message', {'action': 'react', 'messageId': 'x', 'reaction': 'thumbs_up'}, 'refused'),
    ('case_post_message search', 'case_post_message', {'action': 'search', 'caseId': X, 'query': 'x'}, 'allowed'),
    ('case_post_message pinned', 'case_post_message', {'action': 'pinned', 'caseId': X}, 'allowed'),
    ('case_post_message thread', 'case_post_message', {'action': 'thread', 'messageId': 'x'}, 'allowed'),
    ('case_add_note delete', 'case_add_note', {'action': 'delete', 'caseId': X, 'noteId': 'x'}, 'refused'),
]:
    okx, dx = ro.call(tool, args)
    refused = (not okx) and 'read-only mode' in str(dx)
    summary.append((f'read-only {want}: {label}', refused if want == 'refused' else not refused))
ro.close()
shutil.rmtree(WORK, ignore_errors=True)
print('read-only refuse:', not ok, '| read allowed:', ok2)

finish()
