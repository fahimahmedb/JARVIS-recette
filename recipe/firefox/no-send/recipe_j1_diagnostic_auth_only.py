"""J1 diagnostic-only Basic login. No composer writes and no chat action."""
import time

from recipe_browser import TestLogin, _current_origin, _small_field
from recipe_firefox_browser import FirefoxOwnerSession
from recipe_runner import Refused

_CSS="css selector"
_FORM='form.provider-form[data-provider="basic"]'
_MARKER="#jarvis-recipe-browser-ack-marker-v1"


def authenticate_only(session, plan, job, *, credentials, current, deadline):
    from selenium.common.exceptions import StaleElementReferenceException
    def need(ok,reason):
        if not ok:
            raise Refused(reason)
    need(type(session) is FirefoxOwnerSession and callable(credentials) and callable(current)
         and current() is True and session.scope_current() is True and time.monotonic()<deadline,
         "DIAGNOSTIC_BOUND_BROWSER_UNAVAILABLE")
    web=session.driver
    cap=web.capabilities
    need(type(cap) is dict and cap.get("browserName")=="firefox" and cap.get("acceptInsecureCerts") is False
         and web.current_url=="about:blank","DIAGNOSTIC_FIREFOX_STOCK_VERIFIED_TLS_REQUIRED")
    handle=web.current_window_handle
    need(web.window_handles==[handle],"DIAGNOSTIC_FRESH_SINGLE_CONTEXT_REQUIRED")
    def live(*, at_origin=True):
        return (time.monotonic()<deadline and current() is True
                and session.scope_current() is True and web.window_handles==[handle]
                and web.current_window_handle==handle
                and (not at_origin or _current_origin(web.current_url,plan.origin)))
    def wait(read):
        while live():
            try:
                value=read()
                if value is not None:
                    return value
            except StaleElementReferenceException:
                pass
            time.sleep(min(.075,max(0,deadline-time.monotonic())))
        raise Refused("DIAGNOSTIC_BROWSER_SCOPE_ENDED")
    def one(parent,selector,*,editable=False):
        items=tuple(n for n in parent.find_elements(_CSS,selector)
                    if n.is_displayed() and (not editable or n.is_enabled()))
        need(len(items)<=1,"DIAGNOSTIC_BASIC_CONTROL_AMBIGUOUS")
        return items[0] if items else None
    web.implicitly_wait(0)
    web.set_page_load_timeout(max(.05,min(10.0,deadline-time.monotonic())))
    need(live(at_origin=False),"DIAGNOSTIC_BROWSER_SCOPE_ENDED")
    web.get(plan.origin+"/")
    need(live() and not web.find_elements(_CSS,_MARKER),"DIAGNOSTIC_UNEXPECTED_PAGE_OR_MARKER")
    form=wait(lambda:one(web,_FORM))
    user=one(form,'input[name="username"]',editable=True)
    password=one(form,'input[name="password"][type="password"]',editable=True)
    login_button=one(form,'button[type="submit"]',editable=True)
    need(all(n is not None for n in (user,password,login_button)),"DIAGNOSTIC_NATIVE_BASIC_FORM_REQUIRED")
    login=credentials(plan,job)
    need(type(login) is TestLogin and login.namespace==plan.namespace
         and _small_field(login.username,1,128) and _small_field(login.password,1,512)
         and live(),"DIAGNOSTIC_DISPOSABLE_BASIC_UNAVAILABLE")
    user.send_keys(login.username)
    password.send_keys(login.password)
    del login
    need(live(),"DIAGNOSTIC_BROWSER_SCOPE_ENDED")
    login_button.click()  # Basic authentication only; no chat button is located.
    wait(lambda: True if one(web,_FORM) is None else None)
    return handle
