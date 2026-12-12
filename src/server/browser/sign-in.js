// Each page belongs to one server-side login. Keep rotating challenges in this
// document. A regular form navigation lets Chromium follow the registered OAuth
// redirect, including callbacks intercepted by an embedding greeter.
"use strict";
const config = window.$Config;
const form = document.querySelector("#interaction");
const heading = document.querySelector("h1");
const message = document.querySelector("#message");
const account = document.querySelector("#account");
const cancel = document.querySelector("#cancel");
let username = config.username || "";
let flow = config.sFT;
let ctx = config.sCtx;
let submit;
let busy = false;

function screen(title, showAccount = true) {
    form.replaceChildren();
    submit = null;
    heading.textContent = title;
    account.textContent = username;
    account.hidden = !showAccount || !username;
    message.textContent = "";
    heading.focus();
}

function input(label, type, autocomplete, value = "") {
    const wrapper = document.createElement("label");
    const field = document.createElement("input");
    field.type = type;
    field.autocomplete = autocomplete;
    field.required = true;
    field.value = value;
    wrapper.append(label, field);
    form.append(wrapper);
    if (form.querySelector("input") === field) field.focus();
    return field;
}

async function act(action) {
    if (busy) return;
    busy = true;
    try {
        await action();
    } catch {
        message.textContent = "Sign-in could not continue. Cancel and start again.";
    } finally {
        busy = false;
    }
}

function button(label, action, primary = false) {
    const element = document.createElement("button");
    element.textContent = label;
    if (primary) {
        element.type = "submit";
        submit = action;
    } else {
        element.type = "button";
        element.className = "secondary";
        element.addEventListener("click", () => act(action));
    }
    form.append(element);
}

form.addEventListener("submit", event => {
    event.preventDefault();
    if (submit) act(submit);
});

function post(path, fields = {}) {
    const next = document.createElement("form");
    next.method = "post";
    next.action = path;
    for (const [name, value] of Object.entries({
        hpgrequestid: config.sessionId, flowToken: flow, ctx, canary: config.canary, ...fields,
    })) {
        const field = document.createElement("input");
        field.type = "hidden";
        field.name = name;
        field.value = value;
        next.append(field);
    }
    document.body.append(next);
    next.submit();
}

cancel.addEventListener("click", () => post("/common/browser/cancel"));

async function json(path, data, extraHeaders = {}) {
    const options = {
        method: data ? "POST" : "GET",
        headers: { canary: config.canary, ...extraHeaders },
        redirect: "error",
    };
    if (data) {
        options.headers["Content-Type"] = "application/json";
        options.body = JSON.stringify(data);
    }
    const reply = await fetch(path, options);
    if (!reply.ok) throw new Error("Sign-in request failed");
    return reply.json();
}

function accountEntry() {
    screen("Sign in", false);
    const email = input("Email address", "email", "username", username);
    button("Next", () => identify(email.value.trim()), true);
}

async function identify(value) {
    username = value;
    const result = await json("/common/GetCredentialType", {
        username, flowToken: flow, originalRequest: ctx, isRemoteNGCSupported: true,
    });
    if (result.IfExistsResult !== 0) {
        accountEntry();
        message.textContent = "We couldn't find that account. Check the email address and try again.";
        return;
    }
    const credentials = result.Credentials;
    if (credentials.FederationRedirectUrl) {
        location.assign(credentials.FederationRedirectUrl);
        return;
    }
    const methods = [];
    if (credentials.HasAccessPass) methods.push(["Temporary Access Pass", () => secret(true)]);
    if (credentials.HasPassword) methods.push(["Password", () => secret(false)]);
    if (credentials.HasFido) methods.push(["Security key", startFido]);
    if (credentials.HasRemoteNGC) methods.push(["Authenticator notification", startNotification]);

    function choices() {
        screen("Sign-in options");
        for (const [label, action] of methods) button(label, action);
        button("Use another account", accountEntry);
        if (!methods.length) message.textContent = "No sign-in method is available for this account.";
    }
    function secret(tap) {
        screen(tap ? "Enter Temporary Access Pass" : "Enter password");
        const field = input(tap ? "Temporary Access Pass" : "Password", "password",
            tap ? "one-time-code" : "current-password");
        button("Sign in", () => post("/common/login", {
            login: username, loginfmt: username, [tap ? "accesspass" : "passwd"]: field.value,
        }), true);
        if (methods.length > 1) button("Sign-in options", choices);
        button("Use another account", accountEntry);
    }
    if (config.retryMethod === "Password" && credentials.HasPassword) secret(false);
    else if (credentials.HasAccessPass || credentials.HasPassword) secret(credentials.HasAccessPass);
    else choices();
    if (config.retryMethod) message.textContent = "That credential didn't work. Try again.";
}

function startFido() {
    post("/common/fido", {
        flow: "mfa", allowedIdentities: "2", loginCanary: config.canary, canary: flow,
    });
}

function securityKey() {
    screen("Sign in with your security key");
    // A credential can be registered to a parent RP. One WebAuthn request
    // targets one RP, and the browser must use the origin allowed at enrollment.
    const groups = new Map();
    for (const key of config.browserSecurityKeys) {
        if (!key.origins.includes(location.origin)) continue;
        if (!groups.has(key.rpId)) groups.set(key.rpId, []);
        groups.get(key.rpId).push(key);
    }
    if (!groups.size) message.textContent = "No security key is enrolled for this sign-in address.";
    for (const [rpId, keys] of groups) {
        const label = groups.size === 1 ? "Use security key" : `Use security key for ${rpId}`;
        button(label, () => assertKey(rpId, keys), groups.size === 1);
    }
}

async function assertKey(rpId, keys) {
    try {
        const assertion = await navigator.credentials.get({ publicKey: {
            rpId, challenge: new TextEncoder().encode(config.sFidoChallenge),
            allowCredentials: keys.map(key => ({
                type: "public-key", id: Uint8Array.from(atob(key.id.replaceAll("-", "+").replaceAll("_", "/")), ch => ch.charCodeAt(0)),
            })),
            userVerification: keys.some(key => key.requireUV) ? "required" : "preferred",
        }});
        const encode = bytes => btoa(String.fromCharCode(...new Uint8Array(bytes)))
            .replaceAll("+", "-").replaceAll("/", "_").replaceAll("=", "");
        const response = assertion.response;
        post("/common/login", {
            type: "23", ps: "23", lmcCanary: config.sCrossDomainCanary,
            assertion: JSON.stringify({ id: assertion.id, response: {
                clientDataJSON: encode(response.clientDataJSON),
                authenticatorData: encode(response.authenticatorData),
                signature: encode(response.signature),
                userHandle: response.userHandle && encode(response.userHandle),
            }}),
        });
    } catch {
        message.textContent = "Your security key didn't complete sign-in. Try again or cancel.";
    }
}

function processMfa(method) {
    post("/common/SAS/ProcessAuth", {
        login: username, request: ctx,
        mfaAuthMethod: method === "ConsolidatedTelephony" ? "OneWaySMS" : method,
    });
}

function rotate(reply) {
    flow = reply.FlowToken;
    ctx = reply.Ctx;
}

async function waitForApproval(entropy, check) {
    screen("Approve sign-in");
    const instructions = document.createElement("p");
    instructions.textContent = entropy ? `Enter ${entropy} in your Authenticator app.` : "Answer the verification call.";
    form.append(instructions);
    for (let attempt = 0; attempt < 60; attempt++) {
        const status = await check();
        if (status === "done") return;
        if (status === "denied") break;
        await new Promise(resolve => setTimeout(resolve, 5000));
    }
    message.textContent = "Approval was denied or timed out. Cancel and start again.";
}

async function startNotification() {
    const id = config.sessionId;
    const result = await json("/common/GetOneTimeCode", {
        Channel: "Authenticator", OldDeviceCode: id, FlowToken: flow, OriginalRequest: ctx,
    });
    const entropy = result.RemoteNgcParams.Entropy;
    await waitForApproval(entropy, async () => {
        const result = await json("/common/GetSessionState?code=" + encodeURIComponent(id), { DeviceCode: id });
        if (result.AuthorizationState !== 2) return result.AuthorizationState === 0 ? "pending" : "denied";
        post("/common/login", { login: username, loginfmt: username, code: id, psRNGCSLK: id, psRNGCEntropy: entropy });
        return "done";
    });
}

async function startMfa(method) {
    if (method === "FidoKey") return startFido();
    if (method === "AccessPass") {
        screen("Enter Temporary Access Pass");
        const pass = input("Temporary Access Pass", "password", "one-time-code");
        button("Verify", () => post("/common/SAS/ProcessAuth", {
            login: username, loginfmt: username, request: ctx, accesspass: pass.value,
        }), true);
        return;
    }
    const start = await json("/common/SAS/BeginAuth", { Method: "BeginAuth", AuthMethodId: method, ctx, flowToken: flow });
    rotate(start);
    if (method === "PhoneAppNotification" || method.startsWith("TwoWayVoice")) {
        return waitForApproval(start.Entropy, async () => {
            const result = await json("/common/SAS/EndAuth?authMethodId=" + encodeURIComponent(method), null, {
                "x-ms-sessionid": config.sessionId, "x-ms-flowtoken": flow, "x-ms-ctx": ctx,
            });
            if (!result.Success) return result.Retry ? "pending" : "denied";
            rotate(result);
            processMfa(method);
            return "done";
        });
    }
    screen("Enter verification code");
    const code = input("Verification code", "text", "one-time-code");
    code.inputMode = "numeric";
    button("Verify", async () => {
        const reply = await json("/common/SAS/EndAuth", {
            Method: "EndAuth", AuthMethodId: method, SessionId: config.sessionId,
            Ctx: ctx, FlowToken: flow, AdditionalAuthData: code.value,
        });
        if (!reply.Success) {
            code.value = "";
            code.focus();
            message.textContent = reply.Retry ? "That code didn't work. Try again." : "Too many attempts. Cancel and start again.";
            if (!reply.Retry) form.replaceChildren();
            return;
        }
        rotate(reply);
        processMfa(method);
    }, true);
}

function mfa() {
    screen("Verify your identity");
    if (config.retryMethod === "AccessPass") {
        startMfa("AccessPass");
        message.textContent = "That pass didn't work. Try again.";
        return;
    }
    for (const { authMethodId, display } of config.arrUserProofs) {
        let label = display;
        if (["OneWaySMS", "ConsolidatedTelephony"].includes(authMethodId)) label = `Text a code to ${display}`;
        else if (authMethodId === "EmailOTP") label = `Email a code to ${display}`;
        else if (authMethodId.startsWith("TwoWayVoice")) label = `Call ${display}`;
        button(label, () => startMfa(authMethodId));
    }
}

function changePassword() {
    screen("Change your password");
    const current = input("Current password", "password", "current-password");
    const replacement = input("New password", "password", "new-password");
    replacement.minLength = 12;
    const confirm = input("Confirm new password", "password", "new-password");
    button("Change password", async () => {
        if (replacement.value !== confirm.value) {
            message.textContent = "The new passwords must match.";
            return;
        }
        const job = await json("/common/sspr/begin", {
            Ctx: ctx, FlowToken: flow, OldPassword: current.value, NewPassword: replacement.value,
        });
        rotate(job);
        const result = await json("/common/sspr/poll", { Ctx: ctx, FlowToken: flow });
        if (result.IsJobPending) throw new Error("Password change pending");
        post("/common/sspr/confirm", { currentpasswd: current.value, confirmnewpasswd: confirm.value });
    }, true);
}

if (config.sFidoChallenge) securityKey();
else if (config.pgid === "ConvergedTFA") mfa();
else if (config.pgid === "ConvergedChangePassword") changePassword();
else if (username) act(() => identify(username));
else accountEntry();
