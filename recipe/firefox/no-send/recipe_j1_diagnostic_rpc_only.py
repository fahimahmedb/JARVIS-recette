"""Diagnostic-only no-submit RPC policy and local response projection."""
import os
import re
from j1_recipe_common import canonical, write_once

_ALLOWED=frozenset({"ping","runtime.describe","client.hello"})
_CAP="jarvis-documentary-chat-v1"
_PATH="/api/jarvis/private/original/"


def gate_diagnostic_rpc_only(policy):
    before=policy["allow_frame"]
    request=policy["allow_request"]
    def allow_frame(connection,method,params):
        if (type(method) is not str or method not in _ALLOWED or type(params) is not dict
                or method=="client.hello" and any(params.get(k) for k in
                    ("watermarks","session_epochs","session_profiles"))):
            return False
        return before(connection,method,params) is True
    def allow_request(method,path,query):
        return type(path) is str and not path.startswith(_PATH) and request(method,path,query) is True
    return {**policy,"allow_frame":allow_frame,"allow_request":allow_request}


def attach_observer_for_same_private_rpc(rpc, *, window, policy, output, current):
    """The already gated instance stays the exact native class; no global patch."""
    from gateway.jarvis_private_chat_rpc import PrivateChatRPC
    if (type(rpc) is not PrivateChatRPC or rpc.scope_token is not window.scope_token
            or rpc._allow_frame is not policy["allow_frame"]
            or not callable(current) or current() is not True):
        return None
    original=rpc.dispatch
    selected=False
    def describe(request, reply):
        if (type(request) is not dict or request.get("method")!="runtime.describe"
                or type(reply) is not dict or "error" in reply or reply.get("jsonrpc")!="2.0"
                or reply.get("id")!=request.get("id") or not isinstance(reply.get("result"),dict)):
            return
        result=reply["result"]; caps=result.get("capabilities")
        epoch=result.get("authority_epoch"); instance=result.get("instance_id")
        if (type(caps) not in (list,tuple) or not 1<=len(caps)<=64
                or any(type(v) is not str or not re.fullmatch(r"[A-Za-z0-9._:-]{1,100}",v) for v in caps)
                or _CAP not in caps or "jarvis-c1-documentary-chat-v1" in caps
                or result.get("profile_id")!=window.native_profile_id
                or type(instance) is not str or not re.fullmatch(r"[A-Za-z0-9._:-]{1,256}",instance)
                or type(epoch) is not int or not 1<=epoch<2**53 or current() is not True):
            return
        return {"schema":1,"capabilities":list(caps),
                "instance_id":instance,"authority_epoch":epoch}
    async def dispatch(connection,request):
        nonlocal selected
        reply=await original(connection,request)
        selected_reply=None if selected else describe(request,reply)
        transport=getattr(connection,"transport",None)
        original_send=getattr(transport,"write_async",None)
        if selected_reply is not None and callable(original_send):
            selected=True
            async def write_async(frame):
                if frame is not reply:
                    return await original_send(frame)
                try:
                    sent=await original_send(frame)
                    if sent is True and current() is True:
                        write_once(output,canonical(selected_reply))
                    return sent
                finally:
                    if transport.write_async is write_async:
                        transport.write_async=original_send
            # This response object is handed unchanged into the one native
            # WS writer. Do not retain ID, raw frame, credentials or origin.
            transport.write_async=write_async
        return reply
    rpc.dispatch=dispatch
    return dispatch
