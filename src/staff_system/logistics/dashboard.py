"""Minimized scoped operational summary; no safety or financial records."""
class Dashboard:
    def __init__(self,authority):
        self.authority,self.store=authority,authority.store

    def view(self,token,scope):
        p=self.authority.authenticate(token)
        self.authority.require(p,scope,"staff.shift.read",scope.edition_id,"shift")
        values=(scope.org_id,scope.edition_id)
        with self.store.transaction() as db:
            self.authority.require(p,scope,"staff.shift.read",scope.edition_id,"shift")
            manager=self.authority.decision(p,scope,"staff.shift.manage",scope.edition_id,"shift").allowed
            stock=self.authority.decision(p,scope,"staff.inventory.manage",scope.edition_id,"inventory").allowed
            params=values if manager else (*values,p.actor_id)
            clause="" if manager else " AND m.actor_id=? AND m.state='active'"
            tasks=db.execute("SELECT t.id,t.title,t.state,t.revision FROM logistics_tasks t JOIN staff_memberships m ON m.id=t.assignee_id "
                             "WHERE t.org_id=? AND t.edition_id=?"+clause+
                             " ORDER BY CASE t.state WHEN 'in-progress' THEN 0 WHEN 'assigned' THEN 1 ELSE 2 END,t.id LIMIT 101",
                             params).fetchall()
            notices=db.execute("SELECT id,title,body FROM logistics_announcements WHERE org_id=? AND edition_id=? AND state='published' "
                               "ORDER BY occurred_at DESC,id LIMIT 101",values).fetchall()
            # Exhausted and partially lent stock is actionable during an event.
            # Rank these before fully available items, before applying the bound.
            items=db.execute("SELECT i.id,i.name,i.total,i.total-coalesce(sum(CASE WHEN l.state='checked-out' THEN l.quantity ELSE 0 END),0) AS available "
                             "FROM logistics_items i LEFT JOIN logistics_loans l ON l.item_id=i.id WHERE i.org_id=? AND i.edition_id=? "
                             "GROUP BY i.id ORDER BY CASE WHEN available=0 THEN 0 WHEN available<i.total THEN 1 ELSE 2 END,i.id LIMIT 101",values).fetchall() if stock else []
            return {"event_id":scope.edition_id,
                    "tasks":[dict(zip(("id","title","state","revision"),r)) for r in tasks[:100]],
                    "announcements":[dict(zip(("id","title","body"),r)) for r in notices[:100]],
                    "inventory":[dict(zip(("id","name","total","available"),r)) for r in items[:100]],
                    "truncated":any(len(r)>100 for r in (tasks,notices,items))}
