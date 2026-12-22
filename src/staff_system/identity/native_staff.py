"""Distinct, paired Android staff and Registration proof audiences."""
STAFF_ANDROID="lfc-staff-android-api"
REG_ANDROID="lfc-reg-android-staff-api"
ANDROID_ROUTE="android-staff"
LEGACY_ROUTE="staff"


class ScopedAudienceProof:
    def __init__(self,trust,introspector,native_audience):
        self.trust,self.introspector,self.native_audience=trust,introspector,native_audience
        self.native=trust.audience==native_audience

    def inspect(self,token):
        result=self.introspector.inspect(token)
        if type(result) is not dict:return {"active":False}
        value=result.get("aud")
        aud=[value] if type(value) is str else value
        if type(aud) is not list:return {"active":False}
        if self.native:
            if aud!=[self.native_audience]:return {"active":False}
        elif STAFF_ANDROID in aud or REG_ANDROID in aud:
            return {"active":False}
        return result
