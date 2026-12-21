"""Nonsecret, append-only phase witness for the physically scoped diagnostic."""
import fcntl
import os
import stat

PHASES=("PYTHON_ENTERED","TRUSTED_PAYLOAD_IMPORTS","APPROVED_NO_SEND_UNIT",
        "PRIVATE_HTTPS_SOCKET_ADOPTED","APP_SOURCE_AND_RENDERER_VERIFIED",
        "FRESH_TEST_IDENTITY_PREPARED","EXACT_TEST_CORPUS_PREPARED","FIREFOX_SANDBOX_ATTESTED",
        "NATIVE_GUARD_AND_PRIVATE_BRIDGE_READY","NATIVE_BASIC_SCREEN_CLEARED",
        "TRUE_COMPOSER_VISIBLE","FIREFOX_AND_NATIVE_RETIRED")
_MAX=2048


class DiagnosticPhase:
    def __init__(self):
        st=os.fstat(1)
        flags=fcntl.fcntl(1,fcntl.F_GETFL)
        if (os.geteuid()==0 or not stat.S_ISREG(st.st_mode)
                or (st.st_uid,st.st_gid,stat.S_IMODE(st.st_mode),st.st_nlink,st.st_size)!=(0,0,0o600,1,0)
                or flags&os.O_ACCMODE!=os.O_WRONLY or not flags&os.O_APPEND):
            raise OSError("DIAGNOSTIC_PHASE_CHANNEL_UNVERIFIED")
        self.__fd=os.dup(1)    # non-inheritable; neither Gecko nor Hermes gets it
        self.__index=0
        with os.fdopen(os.open("/dev/null",os.O_WRONLY|os.O_CLOEXEC),"wb") as w:
            os.dup2(w.fileno(),1)
        self.note("PYTHON_ENTERED")

    def note(self,label):
        if self.__index>=len(PHASES) or label!=PHASES[self.__index]:
            raise OSError("DIAGNOSTIC_PHASE_ORDER_UNVERIFIED")
        data=(label+"\n").encode("ascii")
        if os.fstat(self.__fd).st_size+len(data)>_MAX or os.write(self.__fd,data)!=len(data):
            raise OSError("DIAGNOSTIC_PHASE_WRITE_UNVERIFIED")
        os.fsync(self.__fd)
        self.__index+=1
