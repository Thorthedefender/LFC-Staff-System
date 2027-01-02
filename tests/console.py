"""Actual owning Staff console HTTPS; scoped operations, restricted incidents."""
import os,json,sys,tempfile,ssl,urllib.request,urllib.error,subprocess,unittest
from pathlib import Path
from threading import Thread
from concurrent.futures import ThreadPoolExecutor
ROOT=Path(__file__).resolve().parents[1]
sys.path.insert(0,str(ROOT/"src"))
from staff_system.bootstrap import verified_foundation


def run(candidate):
    with verified_foundation(candidate):
        from lfc_foundation.config import Config
        from lfc_foundation.data import LocalStore,StoreConfig
        from lfc_foundation.identity import TrustPolicy,SyntheticAuthority
        from lfc_foundation.security import SecretValue,TlsServerPolicy
        from lfc_foundation.values import new_id,encode_canonical
        from staff_system.domain import EventScope,StaffRepository,migrate,verify_schema
        from staff_system.incidents import Incidents
        from lfc_foundation.recovery import BackupContext,encrypt_snapshot,restore_snapshot,schema_digest
        from staff_system import VERSION
        from staff_system.identity import StaffAuthority,Invitations,seed_test_operator
        from staff_system.identity.directory import ADMIN_ACTIONS
        from staff_system.console import ConsoleProvider,ConsoleServer
        from staff_system.console.commands import FIELDS,ANDROID_COMMANDS,ANDROID_ONLY_FIELDS
        from staff_system.logistics.workboard import Workboard

        class ConsoleTests(unittest.TestCase):
            def test_actual_scoped_console_and_safety(self):
                with tempfile.TemporaryDirectory() as temp:
                    root=Path(temp)
                    with LocalStore(StoreConfig(root,"LFC-Staff-System","test")) as store:
                        migrate(store);repo=StaffRepository(store)
                        org,con,venue,event,other,department=[new_id() for _ in range(6)]
                        scope=EventScope(org,event);wrong=EventScope(org,other)
                        repo.create_organization(org,"Synthetic org");repo.create_convention(org,con,"Synthetic con");repo.create_venue(org,venue,"Synthetic venue")
                        for s in (scope,wrong):repo.create_edition(s,con,venue,"Synthetic event","2027-01-01T00:00:00.000Z","2027-01-02T00:00:00.000Z")
                        repo.create_department(scope,department,"Synthetic ops")
                        trust=TrustPolicy("https://staff.synthetic.invalid","lfc-staff-api","staff",staff_acr="urn:lfc:test:mfa")
                        issuer=SyntheticAuthority(Config(profile="test"),trust,clock=lambda:1000)
                        authority=StaffAuthority(store,trust,issuer,clock=lambda:1000);inv=Invitations(authority);admins=[]
                        for _ in range(2):
                            subject=new_id();seed_test_operator(store,trust,scope,subject,new_id(),2000)
                            admins.append(issuer.issue(subject," ".join(ADMIN_ACTIONS)).access)
                        def grant(role,actions):
                            subject=new_id();req=inv.request(admins[0],scope,subject,role,1800)
                            self.assertEqual(inv.approve(admins[1],scope,req),"approved")
                            invitation=inv.issue(admins[0],scope,req)
                            token=issuer.issue(subject,actions).access
                            self.assertEqual(inv.accept(invitation.secret,token),"accepted")
                            return token
                        volunteer=grant("volunteer","staff.shift.read staff.incident.read staff.program.manage")
                        safety=grant("safety-handler","staff.incident.read staff.incident.manage")
                        cert,key=root/"cert.pem",root/"key.pem"
                        subprocess.run(["openssl","req","-x509","-newkey","rsa:2048","-sha256","-nodes","-keyout",str(key),"-out",str(cert),"-days","1","-subj","/CN=synthetic-console","-addext","subjectAltName=IP:127.0.0.1","-addext","basicConstraints=critical,CA:TRUE"],check=True,capture_output=True,timeout=20)
                        incident_key=SecretValue(os.urandom(32))
                        provider=ConsoleProvider(root,trust,issuer,profile="test",clock=lambda:1000,incident_keys={(org,event):incident_key})
                        ctx=ssl.create_default_context(cafile=str(cert))
                        self.assertEqual(json.loads((ROOT/"src/staff_system/console/console-v1.json").read_text())["commands"],{k:list(v) for k,v in FIELDS.items()})
                        with ConsoleServer(provider,TlsServerPolicy(cert,key),profile="test") as server:
                            thread=Thread(target=server.serve_forever,daemon=True);thread.start()
                            def call(command,body=None,token=admins[0],s=scope):
                                req=urllib.request.Request(f"https://127.0.0.1:{server.server_port}/staff/v1/orgs/{s.org_id}/events/{s.edition_id}/console/{command}",
                                    data=encode_canonical(body or {}),headers={"Authorization":"Bearer "+token,"Content-Type":"application/json"})
                                try:
                                    with urllib.request.urlopen(req,context=ctx,timeout=3) as r:return r.status,json.load(r)
                                except urllib.error.HTTPError as exc:return exc.code,json.load(exc)
                            try:
                                self.assertEqual(call("event-publish",{"revision":0}),(200,{"state":"published"}))
                                self.assertEqual(call("directory",token=volunteer)[0],403)
                                session=call("session-info",token=volunteer)[1]
                                self.assertTrue(session["staff_mfa"]);self.assertEqual(session["scope_hints"],["staff.shift.read"])
                                self.assertEqual(session["event_id"],event);self.assertEqual(session["role"],"volunteer")
                                self.assertNotIn("subject",session);self.assertEqual(call("session-info",token=volunteer,s=wrong)[0],403)
                                with ThreadPoolExecutor(max_workers=4) as pool:
                                    self.assertEqual(list(pool.map(lambda _:call("session-info",token=volunteer)[0],range(20))),[200]*20)

                                self.assertGreaterEqual(len(call("directory")[1]["items"]),4)
                                shift=new_id()
                                shift_body={"shift_id":shift,"department":department,"name":"Synthetic shift","starts":"2027-01-01T00:00:00.000Z","ends":"2027-01-01T02:00:00.000Z","capacity":2}
                                self.assertEqual(call("shift-create",shift_body),(200,{"state":"created"}))
                                self.assertEqual(call("shift-create",shift_body),(200,{"state":"created"}))
                                self.assertEqual(call("shift-create",{**shift_body,"capacity":3}),(200,{"state":"conflict"}))
                                self.assertEqual(call("shift-create",shift_body,token=volunteer)[0],403)
                                self.assertEqual(call("shift-create",shift_body,s=wrong)[0],403)
                                self.assertEqual(len(call("shifts")[1]["items"]),1)
                                self.assertEqual(call("shifts",token=volunteer)[1]["items"][0]["id"],shift)
                                self.assertEqual(call("hr-roster",token=volunteer)[0],403)
                                self.assertEqual(call("hr-roster",s=wrong)[0],403)
                                request=call("shift-apply",{"shift":shift},token=volunteer)[1]["id"]
                                projected=call("hr-roster")[1]
                                member=next(row for row in projected["personnel"] if row["role"]=="volunteer")
                                self.assertEqual(call("hr-personnel-label",{"membership_id":member["membership_id"],"revision":0,"display_name":"Synthetic Riley"}),(200,{"state":"updated"}))
                                self.assertEqual(call("hr-personnel-label",{"membership_id":member["membership_id"],"revision":0,"display_name":"Stale"})[0],409)
                                review=call("hr-roster")[1]["pending"][0]
                                self.assertEqual(review["member"],"Synthetic Riley")
                                body={"request_id":request,"review":review["review"],"approve":True}
                                self.assertEqual(call("hr-shift-review",body,token=admins[1])[0],409)
                                self.assertEqual(call("hr-shift-review",body),(200,{"state":"approved"}))
                                approved_shift_request=request
                                self.assertEqual(call("hr-shift-review",body)[0],403)
                                self.assertEqual(call("hr-roster")[1]["pending"],[])
                                self.assertEqual(call("program-admin",token=volunteer)[0],403)
                                room=new_id()
                                room_body={"room_id":room,"name":"Synthetic room","capacity":10}
                                self.assertEqual(call("room-create",room_body),(200,{"state":"created"}))
                                self.assertEqual(call("room-create",room_body),(200,{"state":"created"}))
                                self.assertEqual(call("room-create",dict(room_body,capacity=11)),(200,{"state":"conflict"}))
                                self.assertEqual(call("room-create",dict(room_body,room_id=new_id())),(200,{"state":"conflict"}))
                                vendor_pool={"pool":new_id(),"name":"Synthetic vendor pool","capacity":3,"fee":0}
                                self.assertEqual(call("vendor-pool",vendor_pool),(200,{"state":"created"}))
                                self.assertEqual(call("vendor-pool",vendor_pool),(200,{"state":"created"}))
                                self.assertEqual(call("vendor-pool",dict(vendor_pool,fee=100)),(200,{"state":"conflict"}))
                                self.assertEqual(call("program-admin")[1]["rooms"][0]["id"],room)
                                self.assertEqual(call("program-admin",s=wrong)[0],403)
                                incident=new_id()
                                self.assertEqual(call("incident-report",{"incident":incident,"severity":"critical","summary":"Synthetic restricted","detail":"Fixture only"},token=volunteer),(200,{"state":"reported"}))
                                self.assertEqual(call("incident-read",{"incident":incident},token=volunteer)[0],403)
                                self.assertEqual(call("incident-read",{"incident":incident})[0],403)
                                self.assertEqual(call("incident-read",{"incident":incident},token=safety)[1]["summary"],"Synthetic restricted")
                                self.assertEqual(call("incident-transition",{"incident":incident,"revision":0,"target":"triaged"},token=safety)[1]["state"],"triaged")
                                self.assertEqual(call("incident-queue",{"limit":5},token=safety)[1]["incidents"][0]["state"],"triaged")
                                subject=new_id()
                                request=call("invite-request",{"subject":subject,"role":"editor","expires":1800})[1]["request_id"]
                                self.assertEqual(call("invite-approve",{"request_id":request})[0],403)
                                self.assertEqual(call("invite-approve",{"request_id":request},token=admins[1])[1]["state"],"approved")
                                invitation=call("invite-issue",{"request_id":request})[1]
                                self.assertIn("invitation",invitation)
                                self.assertEqual(inv.accept(invitation["invitation"],issuer.issue(subject,"website.content.edit").access),"accepted")
                                from staff_system.identity.native_staff import STAFF_ANDROID
                                native_trust=TrustPolicy(trust.issuer,STAFF_ANDROID,"staff",staff_acr=trust.staff_acr)
                                native=SyntheticAuthority(Config(profile="test"),native_trust,clock=lambda:1000)
                                principal=authority.authenticate(volunteer)
                                native_token=native.issue(principal.subject,"staff.shift.read").access
                                class TwoAudience:
                                    def inspect(self,token):
                                        row=native.inspect(token);row["aud"]=[STAFF_ANDROID,trust.audience];return row
                                native_provider=ConsoleProvider(root,native_trust,native,profile="test",clock=lambda:1000)
                                self.assertEqual(native_provider.invoke(native_token,None,org,event,"session-info",{})[0],200)
                                self.assertEqual(native_provider.invoke(volunteer,None,org,event,"session-info",{})[0],403)
                                self.assertEqual(native_provider.invoke(native_token,None,org,event,"directory",{})[0],404)
                                native_admin=native.issue(authority.authenticate(admins[0]).subject," ".join(ADMIN_ACTIONS)).access
                                fake_grant=native.issue(principal.subject,"staff.shift.read staff.program.manage staff.vendor.manage").access
                                contract=json.loads((ROOT/"src/staff_system/console/android-console-v1.json").read_text())
                                self.assertEqual(contract["version"],"1.2.0")
                                self.assertEqual(contract["commands"],{k:list(({**FIELDS,**ANDROID_ONLY_FIELDS})[k]) for k in ANDROID_COMMANDS})
                                # Read-only native management projections, fresh owning grants and exact scope.
                                with ConsoleServer(native_provider,TlsServerPolicy(cert,key),profile="test") as nserver:
                                    nthread=Thread(target=nserver.serve_forever,daemon=True);nthread.start()
                                    def ncall(command,token=native_admin,s=scope,body=None):
                                        req=urllib.request.Request(f"https://127.0.0.1:{nserver.server_port}/android-staff/v1/orgs/{s.org_id}/events/{s.edition_id}/console/{command}",data=encode_canonical(body or {}),headers={"Authorization":"Bearer "+token,"Content-Type":"application/json"})
                                        try:
                                            with urllib.request.urlopen(req,context=ctx,timeout=3) as r:return r.status,json.load(r)
                                        except urllib.error.HTTPError as exc:return exc.code,json.load(exc)
                                    try:
                                        # Real owning tasks, current membership and same-scope native revisioned transition.
                                        member=store.connection.execute("SELECT id FROM staff_memberships WHERE actor_id=? AND org_id=? AND edition_id=?",(principal.actor_id,org,event)).fetchone()[0]
                                        admin_actor=authority.authenticate(admins[0]).actor_id
                                        other_member=store.connection.execute("SELECT id FROM staff_memberships WHERE actor_id=? AND org_id=? AND edition_id=?",(admin_actor,org,event)).fetchone()[0]
                                        task,another=new_id(),new_id()
                                        board=Workboard(authority)
                                        self.assertEqual(board.create_task(admins[0],scope,task,department,member,"Synthetic volunteer task"),"assigned")
                                        self.assertEqual(board.create_task(admins[0],scope,another,department,other_member,"Synthetic management task"),"assigned")
                                        notice=new_id();self.assertEqual(board.announce(admins[0],scope,notice,"Synthetic notice","Fixture only"),"published")
                                        code,dashboard=ncall("operations-dashboard",native_token);self.assertEqual(code,200)
                                        self.assertEqual({r["id"] for r in dashboard["tasks"]},{task});self.assertEqual(dashboard["announcements"][0]["id"],notice);self.assertEqual(dashboard["inventory"],[])
                                        self.assertEqual({r["id"] for r in ncall("operations-dashboard")[1]["tasks"]},{task,another})
                                        self.assertEqual(ncall("operations-dashboard",admins[0])[0],403)
                                        self.assertEqual(ncall("operations-dashboard",native_token,s=wrong)[0],403)
                                        def advance(token,task_id,revision,target):return ncall("task-advance",token,body={"task":task_id,"expected":revision,"target":target})
                                        self.assertEqual(advance(native_token,another,0,"in-progress")[0],403)
                                        self.assertEqual(advance(native_token,task,0,"cancelled")[0],403)
                                        self.assertEqual(advance(native_token,task,0,"completed")[0],409)
                                        self.assertEqual(advance(native_token,task,0,"in-progress"),(200,{"state":"in-progress"}))
                                        self.assertEqual(advance(native_token,task,0,"in-progress"),(200,{"state":"in-progress"}))
                                        self.assertEqual(advance(native_admin,task,0,"in-progress")[0],409)
                                        self.assertEqual(advance(native_token,task,1,"completed"),(200,{"state":"completed"}))
                                        self.assertEqual(advance(native_token,task,0,"in-progress")[0],409)
                                        self.assertEqual(advance(native_token,task,1,"completed"),(200,{"state":"completed"}))
                                        self.assertEqual(advance(native_admin,another,0,"cancelled"),(200,{"state":"cancelled"}))
                                        audit=store.connection.execute("SELECT count(*) FROM lfc_audit_v1").fetchone()[0]
                                        self.assertEqual(advance(native_admin,another,0,"cancelled"),(200,{"state":"cancelled"}))
                                        self.assertEqual(store.connection.execute("SELECT count(*) FROM lfc_audit_v1").fetchone()[0],audit)
                                        self.assertEqual(store.connection.execute("SELECT count(*) FROM logistics_task_history WHERE task_id IN (?,?)",(task,another)).fetchone()[0],3)
                                        self.assertEqual(advance(admins[0],task,2,"cancelled")[0],403)
                                        self.assertEqual(ncall("program-admin")[1]["rooms"][0]["id"],room)
                                        self.assertEqual(ncall("vendor-admin"),(200,{"applications":[],"truncated":False}))
                                        for command in ("program-admin","vendor-admin"):
                                            self.assertEqual(ncall(command,fake_grant)[0],403)
                                            self.assertEqual(ncall(command,admins[0])[0],403)
                                            self.assertEqual(ncall(command,s=wrong)[0],403)
                                            self.assertEqual(ncall(command,body={"unexpected":True})[0],400)
                                        for command in ("directory","room-create","vendor-review","finance","incident-queue","invite-request","hr-roster","hr-personnel-label","hr-shift-review"):
                                            self.assertEqual(ncall(command)[0],404)
                                    finally:nserver.shutdown();nthread.join(3)
                                ambiguous=ConsoleProvider(root,native_trust,TwoAudience(),profile="test",clock=lambda:1000)
                                self.assertEqual(ambiguous.invoke(native_token,None,org,event,"session-info",{})[0],403)
                                legacy=ConsoleProvider(root,trust,TwoAudience(),profile="test",clock=lambda:1000)
                                self.assertEqual(legacy.invoke(native_token,None,org,event,"session-info",{})[0],403)
                                self.assertEqual(call("finance")[0],503)
                                self.assertEqual(call("room-create",{"room_id":room,"name":"Synthetic room","capacity":10,"extra":1})[0],400)
                                # Exact application receipt via the real console after closure.
                                panel={"application":new_id(),"title":"Synthetic panel","description":"Fixture only","minutes":60}
                                self.assertEqual(call("panel-apply",panel,token=volunteer),(200,{"state":"pending"}))
                                self.assertEqual(call("panel-review",{"application":panel["application"],"approve":True}),(200,{"state":"approved"}))
                                # Closing a convention must freeze outstanding program decisions.
                                waiting=[dict(panel,application=new_id(),title="Waiting "+str(i)) for i in range(2)]
                                for pending_panel in waiting:
                                    self.assertEqual(call("panel-apply",pending_panel,token=volunteer),(200,{"state":"pending"}))
                                vendor={"application":new_id(),"pool":vendor_pool["pool"],"name":"Synthetic booth","kind":"artist","booths":1}
                                self.assertEqual(call("vendor-apply",vendor,token=volunteer),(200,{"state":"pending"}))
                                self.assertEqual(call("vendor-review",{"application":vendor["application"],"approve":True}),(200,{"state":"approved"}))
                                self.assertEqual(call("vendor-publish",{"application":vendor["application"]}),(200,{"state":"published"}))
                                to_publish=dict(vendor,application=new_id(),name="Allocated but not published")
                                self.assertEqual(call("vendor-apply",to_publish,token=volunteer),(200,{"state":"pending"}))
                                self.assertEqual(call("vendor-review",{"application":to_publish["application"],"approve":True}),(200,{"state":"approved"}))
                                rejected_vendor=dict(vendor,application=new_id(),name="Rejected booth")
                                waiting_vendors=[dict(vendor,application=new_id(),name="Waiting booth "+str(i)) for i in range(2)]
                                for entry in (rejected_vendor,*waiting_vendors):
                                    self.assertEqual(call("vendor-apply",entry,token=volunteer),(200,{"state":"pending"}))
                                self.assertEqual(call("vendor-review",{"application":rejected_vendor["application"],"approve":False}),(200,{"state":"rejected"}))
                                # Separate volunteer applications, including an already-completed rejection
                                # and pending reviews through both ordinary and exact HR console commands.
                                shift_requests=[]
                                for i in range(3):
                                    new_shift=dict(shift_body,shift_id=new_id(),name="Volunteer closure "+str(i),
                                                   starts=f"2027-01-01T{4+2*i:02d}:00:00.000Z",ends=f"2027-01-01T{6+2*i:02d}:00:00.000Z")
                                    self.assertEqual(call("shift-create",new_shift),(200,{"state":"created"}))
                                    status,submitted=call("shift-apply",{"shift":new_shift["shift_id"]},token=volunteer)
                                    self.assertEqual(status,200);self.assertEqual(submitted["state"],"pending")
                                    shift_requests.append(submitted["id"])
                                rejected_shift,direct_pending,hr_pending=shift_requests
                                self.assertEqual(call("shift-review",{"request_id":rejected_shift,"approve":False}),(200,{"state":"rejected"}))
                                old_hr=next(row for row in call("hr-roster")[1]["pending"] if row["request_id"]==hr_pending)
                                self.assertTrue(old_hr["can_approve"])
                                allocations=store.connection.execute("SELECT * FROM vendor_allocations").fetchall()
                                self.assertEqual(repo.transition(scope,1,"closed"),"updated")
                                audit_before=store.connection.execute("SELECT count(*) FROM lfc_audit_v1").fetchone()[0]
                                requests_before=store.connection.execute("SELECT * FROM staff_volunteer_requests ORDER BY id").fetchall()
                                assignments_before=store.connection.execute("SELECT * FROM staff_shift_assignments ORDER BY shift_id,membership_id").fetchall()
                                events_before=store.connection.execute("SELECT * FROM staff_shift_events ORDER BY id").fetchall()
                                current_hr=next(row for row in call("hr-roster")[1]["pending"] if row["request_id"]==hr_pending)
                                self.assertFalse(current_hr["can_approve"])
                                self.assertNotEqual(old_hr["review"],current_hr["review"])
                                # Direct decisions and HR decisions must freeze symmetrically.
                                for approve in (True,False):
                                    self.assertEqual(call("shift-review",{"request_id":direct_pending,"approve":approve}),(200,{"state":"edition-closed"}))
                                    stale={"request_id":hr_pending,"review":old_hr["review"],"approve":approve}
                                    self.assertEqual(call("hr-shift-review",stale)[0],409)
                                    fresh=dict(stale,review=current_hr["review"])
                                    if approve:self.assertEqual(call("hr-shift-review",fresh)[0],409)
                                    else:self.assertEqual(call("hr-shift-review",fresh),(200,{"state":"edition-closed"}))
                                    self.assertEqual(call("shift-review",{"request_id":approved_shift_request,"approve":approve}),(200,{"state":"approved"}))
                                    self.assertEqual(call("shift-review",{"request_id":rejected_shift,"approve":approve}),(200,{"state":"rejected"}))
                                self.assertEqual(call("shift-review",{"request_id":direct_pending,"approve":False},token=volunteer)[0],403)
                                self.assertEqual(call("shift-review",{"request_id":direct_pending,"approve":False},s=wrong)[0],403)
                                self.assertEqual(store.connection.execute("SELECT * FROM staff_volunteer_requests ORDER BY id").fetchall(),requests_before)
                                self.assertEqual(store.connection.execute("SELECT * FROM staff_shift_assignments ORDER BY shift_id,membership_id").fetchall(),assignments_before)
                                self.assertEqual(store.connection.execute("SELECT * FROM staff_shift_events ORDER BY id").fetchall(),events_before)
                                self.assertEqual(store.connection.execute("SELECT count(*) FROM lfc_audit_v1").fetchone()[0],audit_before)
                                self.assertEqual(call("panel-apply",panel,token=volunteer),(200,{"state":"approved"}))
                                self.assertEqual(call("panel-apply",dict(panel,title="Changed"),token=volunteer)[0],403)
                                self.assertEqual(call("panel-apply",dict(panel,application=new_id()),token=volunteer)[0],403)
                                self.assertEqual(call("panel-apply",panel,token=volunteer,s=wrong)[0],403)
                                for pending_panel,approve in zip(waiting,(True,False)):
                                    self.assertEqual(call("panel-review",{"application":pending_panel["application"],"approve":approve}),(200,{"state":"unavailable"}))
                                    self.assertEqual(call("panel-apply",pending_panel,token=volunteer),(200,{"state":"pending"}))
                                    self.assertEqual(store.connection.execute("SELECT state,reviewer FROM panel_applications WHERE id=?",(pending_panel["application"],)).fetchone(),("pending",None))
                                self.assertEqual(call("panel-review",{"application":panel["application"],"approve":True}),(200,{"state":"approved"}))
                                self.assertEqual(store.connection.execute("SELECT count(*) FROM panel_applications").fetchone()[0],3)
                                self.assertEqual(store.connection.execute("SELECT count(*) FROM lfc_audit_v1").fetchone()[0],audit_before)
                                self.assertEqual(call("vendor-apply",vendor,token=volunteer),(200,{"state":"approved"}))
                                self.assertEqual(call("vendor-apply",dict(vendor,booths=2),token=volunteer),(200,{"state":"unavailable"}))
                                self.assertEqual(call("vendor-apply",dict(vendor,application=new_id()),token=volunteer),(200,{"state":"unavailable"}))
                                self.assertEqual(call("vendor-apply",vendor,token=volunteer,s=wrong)[0],403)
                                # A lost review response can be reconciled without allocating another booth,
                                # even after closure. A fresh decision remains forbidden.
                                for entry,decision,state in ((vendor,True,"approved"),(rejected_vendor,False,"rejected")):
                                    body={"application":entry["application"],"approve":decision}
                                    self.assertEqual(call("vendor-review",body),(200,{"state":state}))
                                    self.assertEqual(call("vendor-review",dict(body,approve=not decision)),(200,{"state":state}))
                                    self.assertEqual(call("vendor-review",body,s=wrong)[0],403)
                                    self.assertEqual(call("vendor-review",body,token=volunteer)[0],403)
                                for entry,approve in zip(waiting_vendors,(True,False)):
                                    self.assertEqual(call("vendor-review",{"application":entry["application"],"approve":approve}),(200,{"state":"unavailable"}))
                                    self.assertEqual(store.connection.execute("SELECT state,reviewer FROM vendor_applications WHERE id=?",(entry["application"],)).fetchone(),("pending",None))
                                # An authorized retry acknowledges the recorded
                                # allocation state even after public listing closes.
                                self.assertEqual(call("vendor-publish",{"application":vendor["application"]}),(200,{"state":"published"}))
                                self.assertEqual(call("vendor-publish",{"application":to_publish["application"]}),(200,{"state":"event-unpublished"}))
                                self.assertEqual(call("vendor-publish",{"application":vendor["application"]},token=volunteer)[0],403)
                                self.assertEqual(call("vendor-publish",{"application":vendor["application"]},s=wrong)[0],403)
                                self.assertEqual(store.connection.execute("SELECT count(*) FROM vendor_applications").fetchone()[0],5)
                                self.assertEqual(store.connection.execute("SELECT * FROM vendor_allocations").fetchall(),allocations)
                                self.assertEqual(store.connection.execute("SELECT count(*) FROM lfc_audit_v1").fetchone()[0],audit_before)
                                context=BackupContext("LFC-Staff-System",new_id(),"2027-01-01T00:00:00.000Z",VERSION,schema_digest(store.connection))
                                snapshot_key=SecretValue(os.urandom(32));snapshot=encrypt_snapshot(store,context,snapshot_key)
                                target=root/"isolated-restore"
                                self.assertTrue(restore_snapshot(snapshot,context,snapshot_key,target)["ready"])
                                with LocalStore(StoreConfig(target,"LFC-Staff-System","test")) as restored:
                                    self.assertTrue(verify_schema(restored))
                                    restored_auth=StaffAuthority(restored,trust,issuer,clock=lambda:1000)
                                    self.assertEqual(Incidents(restored_auth,scope,incident_key).read(safety,incident)["summary"],"Synthetic restricted")
                                    self.assertEqual(restored.connection.execute("SELECT count(*) FROM staff_shifts").fetchone(),store.connection.execute("SELECT count(*) FROM staff_shifts").fetchone())

                            finally:server.shutdown();thread.join(3)

        result=unittest.TextTestRunner(verbosity=2).run(unittest.defaultTestLoader.loadTestsFromTestCase(ConsoleTests))
        return 0 if result.wasSuccessful() else 1


if __name__=="__main__":raise SystemExit(run(Path(sys.argv[1]).absolute()))
