"""Scoped minimized administrative projections, provider database only."""
def program_admin(authority,token,scope):
    p=authority.authenticate(token)
    authority.require(p,scope,"staff.program.manage",scope.edition_id,"program")
    vals=(scope.org_id,scope.edition_id);db=authority.store.connection
    rooms=db.execute("SELECT id,name,capacity FROM program_rooms WHERE org_id=? AND edition_id=? ORDER BY id LIMIT 101",vals).fetchall()
    # Prioritize actionable review rows before applying the existing bound.
    apps=db.execute("SELECT id,title,state,minutes FROM panel_applications WHERE org_id=? AND edition_id=? "
                    "ORDER BY CASE state WHEN 'pending' THEN 0 WHEN 'approved' THEN 1 ELSE 2 END,id LIMIT 101",vals).fetchall()
    # Preserve chronological active schedule visibility; cancelled rows follow.
    items=db.execute("SELECT id,application_id,room_id,starts_at,ends_at,state,revision FROM program_items WHERE org_id=? AND edition_id=? "
                     "ORDER BY CASE WHEN state='cancelled' THEN 1 ELSE 0 END,starts_at,id LIMIT 101",vals).fetchall()
    return {"rooms":[dict(zip(("id","name","capacity"),r)) for r in rooms[:100]],
            "applications":[dict(zip(("id","title","state","minutes"),r)) for r in apps[:100]],
            "items":[dict(zip(("id","application_id","room_id","starts_at","ends_at","state","revision"),r)) for r in items[:100]],
            "truncated":any(len(r)>100 for r in (rooms,apps,items))}


def vendor_admin(authority,token,scope):
    p=authority.authenticate(token)
    authority.require(p,scope,"staff.vendor.manage",scope.edition_id,"vendor")
    vals=(scope.org_id,scope.edition_id);db=authority.store.connection
    # Preserve pending reviews and allocated-but-not-published work in the bounded view.
    rows=db.execute("SELECT a.id,a.name,a.kind,a.state,v.state,v.fee_minor FROM vendor_applications a LEFT JOIN vendor_allocations v ON a.id=v.application_id "
                    "WHERE a.org_id=? AND a.edition_id=? "
                    "ORDER BY CASE WHEN a.state='pending' THEN 0 WHEN a.state='approved' AND v.state='allocated' THEN 1 ELSE 2 END,a.id LIMIT 101",vals).fetchall()
    return {"applications":[dict(zip(("id","name","kind","review_state","allocation_state","fee_minor"),r)) for r in rows[:100]],
            "truncated":len(rows)>100}
