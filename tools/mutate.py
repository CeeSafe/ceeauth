#!/usr/bin/env python3
"""Checks the tests themselves: each mutation below breaks one rule in a copy of the sources, and the tests must fail on
every one of them. STORE breaks the in-memory store, and the conformance suite must notice; AUTH breaks the login flows, TOTP
what they do with codes, PASSWORD the hasher, SQLITE and POSTGRES the stores, CBOR, KEYS
and READER what reads passkeys, OIDC what talks to other providers, HTTP the middleware and routes, and the tests of their packages must.

usage: python3 tools/mutate.py [TEXT]     only the mutations whose name contains TEXT
       python3 tools/mutate.py --places   only looks whether what they replace is still there
       python3 tools/postgres.py python3 tools/mutate.py postgres:

Four run at once, or as many as MUTATE_JOBS says.
"""
import concurrent.futures, os, pathlib, queue, re, shutil, subprocess, sys, tempfile, threading

ROOT = pathlib.Path(__file__).resolve().parent.parent

# (name, the text in the source, what replaces it, which occurrence of the text); or, for several changes at once,
# a list of (text, replacement) in place of the text
STORE = [
    ("an address may be taken twice", "|| t.emailAt(user.email.view()).isSome()", "", 0),
    ("an id may be taken twice", "t.userAt(user.id).isSome() || ", "", 0),
    ("setPassword ignores the epoch", "if (t.users[i].epoch != epoch) {", "if (false) {", 0),
    ("setPassword leaves the epoch", "t.users[i].epoch += 1;", "", 0),
    ("setPassword keeps every session", "let _ = t.dropSessions(user, stays);", "", 0),
    ("setPassword keeps no session", "let _ = t.dropSessions(user, stays);", "let _ = t.dropSessions(user, null);", 0),
    ("setPassword leaves reset tokens", "t.dropLinks(user);", "", 0),
    ("setPassword drops every token", "t.dropLinks(user);", "t.dropTokens(user, null);", 0),
    ("a new address leaves the links", "t.dropLinks(user);", "", 1),
    ("a reset leaves the links", "t.dropLinks(user);", "", 2),
    ("links to reset are left", "this.dropTokens(user, Some(Purpose.ResetPassword));", "", 0),
    ("links to change the address are left", "this.dropTokens(user, Some(Purpose.ChangeEmail));", "", 0),
    ("links to set an app up are left", "this.dropTokens(user, Some(Purpose.SecondFactor));", "", 0),
    ("links to add a passkey are left", "this.dropTokens(user, Some(Purpose.AddPasskey));", "", 0),
    ("factor: the link is good twice", "t.dropTokens(user, Some(Purpose.SecondFactor));", "", 0),
    ("upgrade replaces any hash", "Some(h) => h.view() == old,", "Some(h) => true,", 0),
    ("disabling leaves the epoch", "t.users[i].epoch += 1;", "", 1),
    ("disabling leaves sessions", "let _ = t.dropSessions(user, null);", "", 0),
    ("disabling leaves tokens", "t.dropTokens(user, null);", "", 0),
    ("deleting leaves sessions", "let _ = t.dropSessions(user, null);", "", 1),
    ("deleting leaves tokens", "t.dropTokens(user, null);", "", 1),
    ("a disabled user logs in", "t.users[i].disabled || t.users[i].epoch != epoch", "t.users[i].epoch != epoch", 0),
    ("a login from before a change opens", "t.users[i].disabled || t.users[i].epoch != epoch", "t.users[i].disabled", 0),
    ("sessions never expire", "return if (this.sessions[i].liveAt(now)) Some(i) else null;", "return Some(i);", 0),
    ("touch takes seenAt back", "if (now > t.sessions[i].seenAt) {", "if (true) {", 0),
    ("touch takes idleUntil back", "if (idleUntil > t.sessions[i].idleUntil) {", "if (true) {", 0),
    ("renewing leaves authenticatedAt", "this.sessions[at].authenticatedAt = renewal.now;", "", 0),
    ("renewing keeps the old token", "this.sessions[at].token = renewal.next;", "", 0),
    ("anyone ends a session", " && t.sessions[i].user == user) {\n                let _", ") {\n                let _", 0),
    ("the list has dead sessions", "t.sessions[i].user == user && t.sessions[i].liveAt(now)", "t.sessions[i].user == user", 0),
    ("the list has others' sessions", "t.sessions[i].user == user && t.sessions[i].liveAt(now)", "t.sessions[i].liveAt(now)", 0),
    ("the list is not ordered", "while (at > 0 && found[at - 1].seenAt < t.sessions[i].seenAt) {", "while (false) {", 0),
    ("a disabled user gets a token", "if (t.users[i].disabled) {", "if (false) {", 0),
    ("a reset token for another address", "if (token.purpose != Purpose.VerifyEmail) {\n                return Ok(false);\n            }", "if (token.purpose != Purpose.VerifyEmail) {\n                t.tokens.push(token).mapErr(storeMemory)?;\n                return Ok(true);\n            }", 0),
    ("an address changes with no link", "let shown = proof ?? { return Ok(false); };", "let shown = proof ?? token.token;\n            if (proof.isNull()) {\n                t.tokens.push(token).mapErr(storeMemory)?;\n                return Ok(true);\n            }", 0),
    ("an address changes with any link", "t.tokenAt(shown, Purpose.ChangeEmail, now)", "t.tokenAt(shown, Purpose.ResetPassword, now)", 0),
    ("an address changes with an old link", "t.tokenAt(shown, Purpose.ChangeEmail, now)", "t.tokenAt(shown, Purpose.ChangeEmail, 0)", 0),
    ("an address changes with another's link", "if (t.tokens[k].user != token.user) {", "if (false) {", 0),
    ("a token replaces none", "t.dropTokens(token.user, Some(token.purpose));", "", 0),
    ("a token replaces every purpose's", "t.dropTokens(token.user, Some(token.purpose));", "t.dropTokens(token.user, null);", 0),
    ("a token is for any purpose", "t.token == token && t.purpose == purpose &&", "t.token == token &&", 0),
    ("tokens never expire", " && now < t.expiresAt) {\n                return", ") {\n                return", 0),
    ("a verification token is good twice", "let used = t.tokens.swapRemove(i);", "let used = OneTimeToken { token: token, user: user, purpose: Purpose.VerifyEmail, email: t.tokens[i].email.clone().mapErr(storeMemory)?, expiresAt: 0 };", 0),
    ("another's address is given away", "if (h != at) {", "if (false) {", 0),
    ("verifying notes nothing", "t.users[at].emailVerifiedAt = Some(now);\n        return Ok(Verified", "return Ok(Verified", 0),
    ("a reset leaves the epoch", "t.users[at].epoch += 1;", "", 0),
    ("a reset verifies nothing", "if (t.users[at].emailVerifiedAt.isNull()) {", "if (false) {", 0),
    ("a reset moves the first proof", "if (t.users[at].emailVerifiedAt.isNull()) {", "if (true) {", 0),
    ("a reset leaves sessions", "let _ = t.dropSessions(user, null);", "", 2),
    ("tries are not kept", "Some(i) => { t.tries[i].until = next; }", "Some(i) => {}", 0),
    ("tries are not forgotten", "let _ = t.tries.swapRemove(i);\n                return Ok();", "return Ok();", 0),
    ("events have no limit", "i > 0 && found.length < limit as usize", "i > 0", 0),
    ("events are everybody's", "if (t.events[i].user == Some(user)) {", "if (true) {", 0),
    ("purge takes live sessions", "if (t.sessions[i].liveAt(now)) {\n                i += 1;", "if (false) {\n                i += 1;", 0),
    ("purge leaves tokens", "if (now < t.tokens[i].expiresAt) {", "if (true) {", 0),
    ("factor: a password is enough", "else if (at.isNull()) Opened.Done else Opened.NeedsCode;", "else Opened.Done;", 0),
    ("factor: a code is good twice", "if (step <= this.factors[i].step) {", "if (step < this.factors[i].step) {", 0),
    ("factor: an older code is good", "if (step <= this.factors[i].step) {", "if (step == this.factors[i].step) {", 0),
    ("factor: a used code is not noted", "this.factors[i].step = step;", "", 0),
    ("factor: a right code gives no tries back", "this.factors[i].tries = 0;", "", 0),
    ("factor: anybody's recovery code is good", "if (this.codes[i].user == user && this.codes[i].code == code) {", "if (this.codes[i].code == code) {", 0),
    ("factor: any recovery code is good", "if (this.codes[i].user == user && this.codes[i].code == code) {", "if (this.codes[i].user == user) {", 0),
    ("factor: a recovery code is good twice", "let _ = this.codes.swapRemove(i);\n                        return", "return", 0),
    ("factor: turning it off leaves the recovery codes", "this.dropCodes(user);", "", 0),
    ("factor: everybody's recovery codes end", "if (this.codes[i].user == user) {", "if (true) {", 0),
    ("factor: turning it on leaves the secret to confirm", "this.dropDraft(user);", "", 0),
    ("factor: a password changes without proof", "let enough = t.prove(user, p, Asked.Confirm(user));", "let enough = Opened.Done;", 0),
    ("factor: a session of another is kept", "if (t.sessions[at].user != user) {", "if (false) {", 0),
    ("factor: a password changes and the token stays", "t.renew(at, k);\n            stays = Some(k.next);", "stays = Some(k.token);", 0),
    ("factor: a session opens without proof", "let enough = t.prove(session.user, proof, Asked.LogIn);", "let enough = Opened.Done;", 0),
    ("factor: a session is renewed without proof", "let enough = t.prove(user, proof, Asked.Confirm(user));", "let enough = Opened.Done;", 0),
    ("factor: any link will do", "t.tokenAt(token, Purpose.SecondFactor, now)", "t.tokenAt(token, Purpose.VerifyEmail, now)", 0),
    ("factor: an old link will do", "t.tokenAt(token, Purpose.SecondFactor, now)", "t.tokenAt(token, Purpose.SecondFactor, 0)", 0),
    ("factor: disabling leaves the secret to confirm", "            t.dropDraft(user);\n", "", 0),
    ("factor: deleting leaves it", "        let _ = t.dropFactor(user, null);\n", "", 0),
    ("factor: a second secret is not the one", "        t.dropDraft(user);\n        t.drafts.push", "        t.drafts.push", 0),
    ("factor: a secret can be confirmed for ever", "return Ok(if (now < t.drafts[i].until)", "return Ok(if (true)", 0),
    ("factor: a secret is confirmed too late", " || keep.now >= t.drafts[i].until", "", 0),
    ("factor: another secret is turned on", "t.drafts[i].secret != secret || ", "", 0),
    ("factor: turning it on leaves the sessions", "let _ = t.dropSessions(user, Some(keep.next));", "", 0),
    ("factor: turning it on leaves the token", "t.renew(at, keep);\n        let _ = t.dropSessions(user, Some(keep.next));", "let _ = t.dropSessions(user, Some(keep.token));", 0),
    ("factor: turning it on from another's session", "let at = t.liveAt(keep.token, keep.now) ?? { return Ok(false); };\n        if (t.sessions[at].user != user) {", "let at = t.liveAt(keep.token, keep.now) ?? { return Ok(false); };\n        if (false) {", 0),
    ("factor: everybody's codes are counted", "if (t.codes[k].user == user) {", "if (true) {", 0),
    ("factor: tries have no end", "if (t.factors[i].tries >= most) {", "if (false) {", 0),
    ("factor: one try too many", "if (t.factors[i].tries >= most) {", "if (t.factors[i].tries > most) {", 0),
    ("factor: tries are not counted", "t.factors[i].tries += 1;", "", 0),
    ("factor: new recovery codes leave the old ones", "t.dropCodes(user);", "", 0),
    ("factor: recovery codes without it", "if (!t.protected(user)) {\n            return Ok(false);", "if (false) {\n            return Ok(false);", 0),
    ("factor: a new address needs a link", "if (!t.protected(token.user)) {", "if (true) {", 0),
    ("factor: purge leaves secrets", "if (now < t.drafts[i].until) {", "if (true) {", 0),
    ("factor: purge takes good secrets", "if (now < t.drafts[i].until) {", "if (false) {", 0),
    ("passkey: a passkey needs no challenge", "let c = this.challengeAt(p.challenge, asked, p.now) ?? { return Opened.BadPasskey; };", "let c = this.challengeAt(p.challenge, asked, p.now) ?? 0;", 0),
    ("passkey: any challenge will do", "c.digest == digest && c.asked == asked", "c.digest == digest", 0),
    ("passkey: challenges have no end", "&& now < c.expiresAt", "", 0),
    ("passkey: a challenge is good twice", "let _ = this.challenges.swapRemove(c);", "", 0),
    ("passkey: anybody's passkey is good", "this.passkeys[i].id == passkey && this.passkeys[i].user == user", "this.passkeys[i].id == passkey", 0),
    ("passkey: a counter may go back", "&& p.counter <= before", "&& false", 0),
    ("passkey: a counter may stand still", "&& p.counter <= before", "&& p.counter < before", 0),
    ("passkey: no counter is a copy", "(before != 0 || p.counter != 0) && ", "", 0),
    ("passkey: a counter may go back to none", "(before != 0 || p.counter != 0)", "p.counter != 0", 0),
    ("passkey: the counter is not kept", "this.passkeys[i].counter = p.counter;", "", 0),
    ("passkey: its use is not noted", "this.passkeys[i].usedAt = Some(p.now);", "", 0),
    ("passkey: a backup is not noted", "this.passkeys[i].backedUp = p.backedUp;", "", 0),
    ("passkey: the switch lets a password in", "return if (only) Opened.NeedsPasskey else if", "return if", 0),
    ("passkey: the switch lets a code in", "                if (only) {\n                    return Opened.NeedsPasskey;\n                }\n", "", 0),
    ("passkey: a login takes a question of another kind", "t.prove(session.user, proof, Asked.LogIn)", "t.prove(session.user, proof, Asked.Confirm(session.user))", 0),
    ("passkey: disabling leaves challenges", "            t.dropChallenges(user);\n", "", 0),
    ("passkey: deleting leaves passkeys", "        t.dropPasskeys(user);\n", "", 0),
    ("passkey: everybody's challenges end", "asked == Asked.Confirm(user) || asked == Asked.Add(user)", "true", 0),
    ("passkey: everybody's passkeys go", "if (this.passkeys[i].user == user) {", "if (true) {", 0),
    ("passkey: a reset removes passkeys anyway", "if (dropOthers && !t.protected(user)) {", "if (!t.protected(user)) {", 0),
    ("passkey: a reset never removes passkeys", "if (dropOthers && !t.protected(user)) {", "if (false) {", 0),
    ("passkey: a mailbox removes the passkeys that protect", "if (dropOthers && !t.protected(user)) {", "if (dropOthers) {", 0),
    ("passkey: one is added without a session", "if (t.sessions[at].user != user) {\n            return Ok(PasskeyAdded.Refused);", "if (false) {\n            return Ok(PasskeyAdded.Refused);", 0),
    ("passkey: one is added without a link", "if (!t.protected(user)) {\n            let shown", "if (false) {\n            let shown", 0),
    ("passkey: who is protected needs a link", "if (!t.protected(user)) {\n            let shown", "if (true) {\n            let shown", 0),
    ("passkey: one is added with another's link", "if (t.tokens[k].user != user) {\n                return Ok(PasskeyAdded.NeedsLink);", "if (false) {\n                return Ok(PasskeyAdded.NeedsLink);", 0),
    ("passkey: one is added with another link", "t.tokenAt(shown, Purpose.AddPasskey, now)", "t.tokenAt(shown, Purpose.SecondFactor, now)", 0),
    ("passkey: two users have one", "t.passkeys[i].credential.view().equals(passkey.credential.view()) || ", "", 0),
    ("passkey: one too many", "own >= most", "own > most", 0),
    ("passkey: one is added to any question", "t.challengeAt(challenge, Asked.Add(user), now)", "t.challengeAt(challenge, Asked.Confirm(user), now)", 0),
    ("passkey: a link adds two", "t.dropTokens(user, Some(Purpose.AddPasskey));", "", 0),
    ("passkey: a question adds two", "let _ = t.challenges.swapRemove(c);", "", 0),
    ("passkey: the list is everybody's", "if (p.user == user) {", "if (true) {", 0),
    ("passkey: the last one goes", "if (own == 1 && t.onlyAt(user).isSome()) {", "if (false) {", 0),
    ("passkey: the last one always stays", "if (own == 1 && t.onlyAt(user).isSome()) {", "if (own == 1) {", 0),
    ("passkey: removing one leaves the sessions", "let _ = t.dropSessions(user, keep);\n        return Ok(PasskeyRemoved.Done);", "return Ok(PasskeyRemoved.Done);", 0),
    ("passkey: the switch without a passkey", "let enough = t.provePasskey(user, proof, Asked.Confirm(user));", "let enough = Opened.Done;", 0),
    ("passkey: the switch from another's session", "if (t.sessions[at].user != user) {\n            return Ok(Opened.Refused);", "if (false) {\n            return Ok(Opened.Refused);", 0),
    ("passkey: the switch leaves the sessions", "t.renew(at, keep);\n        let _ = t.dropSessions(user, Some(keep.next));\n        return Ok(Opened.Done);", "t.renew(at, keep);\n        return Ok(Opened.Done);", 0),
    ("passkey: the switch leaves the old codes", "t.dropCodes(user);\n        for (code in codes) {\n            t.codes.push(RecoveryCode { user: user, code: code }).mapErr(storeMemory)?;\n        }\n        t.renew(at, keep);\n        let _ = t.dropSessions(user, Some(keep.next));\n        return Ok(Opened.Done);", "for (code in codes) {\n            t.codes.push(RecoveryCode { user: user, code: code }).mapErr(storeMemory)?;\n        }\n        t.renew(at, keep);\n        let _ = t.dropSessions(user, Some(keep.next));\n        return Ok(Opened.Done);", 0),
    ("passkey: the app goes and takes the switch", "if (part != Some(FactorPart.App) && this.dropOnly(user)) {", "if (this.dropOnly(user)) {", 0),
    ("passkey: a password is let in and the app goes", "if (part != Some(FactorPart.OnlyPasskeys)) {", "if (true) {", 0),
    ("passkey: codes go though something is on", "if (!this.protected(user)) {\n            this.dropCodes(user);\n        }", "this.dropCodes(user);", 0),
    ("passkey: purge leaves challenges", "if (now < t.challenges[i].expiresAt) {", "if (true) {", 0),
    ("passkey: purge takes good challenges", "if (now < t.challenges[i].expiresAt) {", "if (false) {", 0),
    # Those that look in one transaction and act in another: only callers at the same moment can tell.
    ("race: a reset looks, then acts",
     """        var guard = await this.lock()?;
        let t = guard.data();
        let i = t.tokenAt(token, Purpose.ResetPassword, now) ?? { return Ok(null); };
        let user = t.tokens[i].user;
""",
     """        let user = await this.tokenOwner(token, Purpose.ResetPassword, now)? ?? { return Ok(null); };
        let _ = await Timer.sleep(5);
        var guard = await this.lock()?;
        let t = guard.data();
""", 0),
    ("race: a new user looks, then acts",
     """        var guard = await this.lock()?;
        let t = guard.data();
        if (t.userAt(user.id).isSome() || t.emailAt(user.email.view()).isSome()) {
            return Ok(Created.Taken);
        }
""",
     """        if (await this.userById(user.id)?.isSome() || await this.userByEmail(user.email.view())?.isSome()) {
            return Ok(Created.Taken);
        }
        let _ = await Timer.sleep(5);
        var guard = await this.lock()?;
        let t = guard.data();
""", 0),
    ("race: a login looks, then acts",
     """        var guard = await this.lock()?;
        let t = guard.data();
        let i = t.userAt(session.user) ?? { return Ok(Opened.Refused); };
        if (t.users[i].disabled || t.users[i].epoch != epoch) {
            return Ok(Opened.Refused);
        }
""",
     """        let found = await this.userById(session.user)? ?? { return Ok(Opened.Refused); };
        if (found.disabled || found.epoch != epoch) {
            return Ok(Opened.Refused);
        }
        let _ = await Timer.sleep(5);
        var guard = await this.lock()?;
        let t = guard.data();
""", 0),
    ("org: an id may be taken twice", "t.organizationAt(organization.id).isSome() || ", "", 0),
    ("org: a disabled user creates one", " || !t.enabled(owner)", "", 0),
    ("org: outsiders are told it exists", "let i = this.memberAt(organization, who) ?? { return Change.Missing; };", "let i = this.memberAt(organization, who) ?? { return Change.Forbidden; };", 0),
    ("org: a disabled user keeps their role", "if (!this.enabled(who)) {", "if (false) {", 0),
    ("org: every member may do all", "return if (this.members[i].role.manages(role)) Change.Done else Change.Forbidden;", "return Change.Done;", 0),
    ("org: a disabled owner is enough", " && this.enabled(m.user)", "", 0),
    ("org: another's owner is enough", "m.organization == organization && m.role == Role.Owner && m.user != user", "m.role == Role.Owner && m.user != user", 0),
    ("org: an admin is enough", "m.role == Role.Owner && m.user != user", "m.role != Role.Member && m.user != user", 0),
    ("org: anyone renames it", "let may = t.may(id, by, Role.Member);", "let may = t.may(id, null, Role.Member);", 0),
    ("org: an admin deletes it", "let may = t.may(id, by, Role.Owner);", "let may = t.may(id, by, Role.Member);", 0),
    ("org: deleting leaves members", "if (t.members[i].organization == id) {", "if (false) {", 0),
    ("org: deleting takes every member", "if (t.members[i].organization == id) {", "if (true) {", 0),
    ("org: deleting leaves invitations", "if (t.invitations[i].organization == id) {", "if (false) {", 0),
    ("org: deleting takes every invitation", "if (t.invitations[i].organization == id) {", "if (true) {", 0),
    ("org: a deleted user stays a member", "if (t.members[k].user == user) {", "if (false) {", 0),
    ("org: a deleted user was the last owner", "if (m.user == user && m.role == Role.Owner &&", "if (false &&", 0),
    ("org: members are not ordered", "while (at > 0 && before(m.user, found[at - 1].user)) {", "while (at > 0) {", 0),
    ("org: pages overlap", "Some(a) => before(a, m.user),", "Some(a) => !before(m.user, a),", 0),
    ("org: pages have no limit", "if (found.length > limit as usize) {", "if (false) {", 0),
    ("org: an admin makes admins", "let mayGive = t.may(organization, by, role);", "let mayGive = t.may(organization, by, Role.Member);", 0),
    ("org: an admin lowers admins", "let mayTake = t.may(organization, by, had);", "let mayTake = Change.Done;", 0),
    ("org: the last owner steps down", "if (had == Role.Owner && role != Role.Owner &&", "if (false &&", 0),
    ("org: an owner cannot stay one", "if (had == Role.Owner && role != Role.Owner &&", "if (had == Role.Owner &&", 0),
    ("org: lowering leaves invitations", "t.dropInvitationsBy(user, Some(organization), role);", "", 0),
    ("org: lowering ends all invitations", "t.dropInvitationsBy(user, Some(organization), role);", "t.dropInvitationsBy(user, Some(organization), Role.Member);", 0),
    ("org: nobody may leave", "if (by == Some(user) && t.enabled(user)) null else by", "by", 0),
    ("org: anyone removes anyone", "let may = t.may(organization, asked, had);", "let may = Change.Done;", 0),
    ("org: the last owner leaves", "if (had == Role.Owner && !t.ownedWithout(organization, user)) {", "if (false) {", 0),
    ("org: removing leaves their invitations", "t.dropInvitationsBy(user, Some(organization), Role.Member);", "", 0),
    ("org: lowering ends invitations elsewhere", "t.dropInvitationsBy(user, Some(organization), role);", "t.dropInvitationsBy(user, null, role);", 0),
    ("org: removing ends invitations elsewhere", "t.dropInvitationsBy(user, Some(organization), Role.Member);", "t.dropInvitationsBy(user, null, Role.Member);", 0),
    ("org: removing leaves the way back in", "let _ = t.invitations.swapRemove(back);", "let _ = back;", 0),
    ("org: disabling leaves their invitations", "t.dropInvitationsBy(user, null, Role.Member);", "", 0),
    ("org: deleting a user leaves invitations", "t.dropInvitationsBy(user, null, Role.Member);", "", 1),
    ("org: an admin invites an owner", "t.may(invitation.organization, invitation.invitedBy, invitation.role)", "t.may(invitation.organization, invitation.invitedBy, Role.Member)", 0),
    ("org: an invitation replaces none", "Some(i) => { t.invitations[i] = invitation; }", "Some(i) => { t.invitations.push(invitation).mapErr(storeMemory)?; }", 0),
    ("org: an invitation replaces another's", "this.invitations[i].organization == organization && this.invitations[i].email.view() == email", "this.invitations[i].email.view() == email", 0),
    ("org: invitations never expire", "this.invitations[i].token == token && now < this.invitations[i].expiresAt", "this.invitations[i].token == token", 0),
    ("org: the list has dead invitations", "t.invitations[i].organization == organization && now < t.invitations[i].expiresAt", "t.invitations[i].organization == organization", 0),
    ("org: an admin withdraws an owner's", "let may = t.may(organization, by, t.invitations[i].role);", "let may = t.may(organization, by, Role.Member);", 0),
    ("org: an unverified address accepts", "t.users[at].emailVerifiedAt.isSome() && t.users[at].email.view() == ", "t.users[at].email.view() == ", 0),
    ("org: another address accepts", " && t.users[at].email.view() == t.invitations[i].email.view()", "", 0),
    ("org: a disabled user accepts", "if (t.users[at].disabled || !proven) {", "if (!proven) {", 0),
    ("org: an invitation is good twice", "let used = t.invitations.swapRemove(i);", "let used = t.invitations[i].copy().mapErr(storeMemory)?;", 0),
    ("org: a member joins again", "if (t.memberAt(used.organization, user).isSome()) {", "if (false) {", 0),
    ("org: events are everybody's", "if (t.events[i].organization == Some(organization)) {", "if (true) {", 0),
    ("org: purge leaves invitations", "if (now < t.invitations[i].expiresAt) {", "if (true) {", 0),
    ("race: owners look, then leave",
     [("""user: Id, by: Id?) -> Result<Change, StoreError> {
        var guard = await this.lock()?;
        let t = guard.data();
        // Whoever leaves""",
       """user: Id, by: Id?) -> Result<Change, StoreError> {
        if (by == Some(user) && await this.lastOwner(organization, user)?) {
            return Ok(Change.LastOwner);
        }
        let _ = await Timer.sleep(5);
        var guard = await this.lock()?;
        let t = guard.data();
        // Whoever leaves"""),
      ("if (had == Role.Owner && !t.ownedWithout(organization, user)) {", "if (false) {"),
      ("impl MemoryStore {", """impl MemoryStore {
    async fn lastOwner(borrow this, organization: Id, user: Id) -> Result<bool, StoreError> {
        var guard = await this.lock()?;
        let t = guard.data();
        let i = t.memberAt(organization, user) ?? { return Ok(false); };
        return Ok(t.members[i].role == Role.Owner && !t.ownedWithout(organization, user));
    }
""")], None, 0),
    ("purge takes live throttles", "if (now < t.tries[i].until) {", "if (false) {", 0),
]

STORE += [
    ("provider: a visit has no end", "&& now < this.visits[i].expiresAt", "", 0),
    ("provider: somebody comes back twice", "if (t.visits[i].outsider.isSome()) {", "if (false) {", 0),
    ("provider: a visit ends as soon as it would have", "t.visits[i].expiresAt = until;", "", 0),
    ("provider: a second link is kept", "if (t.visits[i].outsider.isNull() || t.visits[i].link.isSome()) {", "if (t.visits[i].outsider.isNull()) {", 0),
    ("provider: a link before anybody is back", "if (t.visits[i].outsider.isNull() || t.visits[i].link.isSome()) {", "if (t.visits[i].link.isSome()) {", 0),
    ("provider: whoever came back is good", "Some(o) => o.issuer.view() == issuer && o.subject.view() == subject,", "Some(o) => true,", 0),
    ("provider: another provider's user is the same", "Some(o) => o.issuer.view() == issuer && o.subject.view() == subject,", "Some(o) => o.subject.view() == subject,", 0),
    ("provider: anybody's identity is good", "this.identities[i].id == p.identity && this.identities[i].user == user", "this.identities[i].id == p.identity", 0),
    ("provider: a visit for one thing does for another", "if (this.visits[v].asked != asked) {", "if (false) {", 0),
    ("provider: a visit logs in twice", "let _ = this.visits.swapRemove(v);\n            this.identities[i].usedAt", "this.identities[i].usedAt", 0),
    ("provider: its use is not noted", "this.identities[i].usedAt = Some(p.now);", "", 0),
    ("provider: it stands for a second factor", "Beside.Nothing => Proof.Password,", "Beside.Nothing => { return Opened.Done; }", 0),
    ("provider: a disabled user connects", "if (t.users[at].disabled || !t.cameBack(", "if (!t.cameBack(", 0),
    ("provider: a mailbox connects beside a second factor", "            if (second) {\n                return Ok(IdentityConnected.NeedsSession);\n            }\n", "", 0),
    ("provider: another's session connects", "if (t.visits[v].asked != Asked.Add(user) || t.sessions[s].user != user) {", "if (t.visits[v].asked != Asked.Add(user)) {", 0),
    ("provider: another visit connects", "if (t.visits[v].asked != Asked.Add(user) || t.sessions[s].user != user) {", "if (t.sessions[s].user != user) {", 0),
    ("provider: any link connects", "Some(l.token) == link && l.email.view() == t.users[at].email.view()", "l.email.view() == t.users[at].email.view()", 0),
    ("provider: a link to an old address connects", "Some(l.token) == link && l.email.view() == t.users[at].email.view()", "Some(l.token) == link", 0),
    ("provider: disabling leaves visits", "            t.dropVisits(user);\n", "", 0),
    ("provider: everybody's identities go", "if (this.identities[i].user == user) {", "if (true) {", 0),
    ("provider: everybody's visits end", "if (asked == Asked.Confirm(user) || asked == Asked.Add(user)) {\n                let _ = this.visits", "if (true) {\n                let _ = this.visits", 0),
    ("provider: removing leaves the sessions", "let _ = t.identities.swapRemove(i);\n                let _ = t.dropSessions(user, keep);", "let _ = t.identities.swapRemove(i);", 0),
    ("provider: anybody removes it", "t.identities[i].id == identity && t.identities[i].user == user", "t.identities[i].id == identity", 0),
    ("provider: purge leaves visits", "if (now < t.visits[i].expiresAt) {", "if (true) {", 0),
    ("provider: purge takes good visits", "if (now < t.visits[i].expiresAt) {", "if (false) {", 0),
]
AUTH_PROVIDERS = [
    ("auth: provider: the state is not compared", "visit.provider.view() != name || !ours", "visit.provider.view() != name", 0),
    ("auth: provider: any provider may answer", "|| visit.provider.view() != name ||", "||", 0),
    ("auth: provider: a code is spent for a session that is gone", "if (owner.isSome() && !await this.isOpenOf(token, owner)?) {", "if (false) {", 0),
    ("auth: provider: a name that is none", "if (!isName(came.issuer.view(), 2048) || !isName(came.subject.view(), 255)) {", "if (false) {", 0),
    ("auth: provider: an address that is none", "Some(e) => normalEmail(e.view()).mapErr(noMemory)?,", "Some(e) => Some(e.clone().mapErr(noMemory)?),", 0),
    ("auth: provider: a disabled user is told apart", "            if (user.disabled) {\n                return Ok(ProviderResult.Mailed);\n            }\n", "", 0),
    ("auth: provider: a link beside a second factor", "            if ((await this.accounts.secondFactor(user.id)).mapErr(stored)?.isSome()) {\n                await this.tellOfProvider(MailKind.ProviderNeedsLogin", "            if (false) {\n                await this.tellOfProvider(MailKind.ProviderNeedsLogin", 0),
    ("auth: provider: any link makes an account", "if (l.token != shown) {", "if (false) {", 0),
    ("auth: provider: connecting needs no recent login", "                if (!this.isRecent(borrow s)) {\n                    return Ok(ProviderStart.LoginAgain);\n                }\n", "", 0),
    ("auth: provider: removing needs no recent login", "        if (!this.isRecent(borrow session)) {\n            return Ok(IdentityResult.LoginAgain);\n        }\n", "", 0),
    ("auth: provider: the provider need not ask again", "asked != Asked.LogIn)) {", "false)) {", 0),
    ("auth: provider: visits have no limit", "return Ok(ProviderStart.Wait(wait));", "", 0),
    ("auth: provider: answers have no limit", "        let wait = await this.tryAnswer(client, now)?;\n        if (wait > 0) {\n            return Ok(ProviderResult.Wait(wait));\n        }\n", "", 0),
    ("auth: provider: codes after a provider have no limit", "        let wait = await this.tryAnswer(client, now)?;\n        if (wait > 0) {\n            return Ok(ProviderResult.Wait(wait));\n        }\n", "", 1),
    ("auth: provider: a visit takes an hour", "expiresAt: this.clock.now() + this.settings.visitMs,", "expiresAt: this.clock.now() + this.settings.resetMs,", 0),
    ("auth: provider: a link lasts as long as a visit", "(if (known.isSome()) this.settings.visitMs else this.settings.resetMs)", "this.settings.visitMs", 0),
    ("auth: provider: connecting is not told", "await this.tellOfProvider(MailKind.ProviderConnected, u.email.view(), name, borrow identity.email)?;", "", 0),
    ("auth: provider: a first login is not told", "        if (before) {", "        if (false) {", 0),
    ("auth: provider: removing is not told", "await this.tellOfProvider(MailKind.ProviderRemoved, to.view(), name.view(), borrow own[i].email)?;", "", 0),
    ("auth: provider: connecting is not noted", "await this.note(EventKind.ProviderConnected, Some(user.id), client, now);", "", 0),
    ("auth: provider: a used recovery code is not told", "Beside.Recovery(_) => { await this.recovered(user, client, now); }", "Beside.Recovery(_) => {}", 0),
    ("auth: provider: a link is mailed to the address there", "await this.mailLink(browser, MailKind.ConnectProvider, email, name,", "await this.mailLink(browser, MailKind.ConnectProvider, (match (borrow came.email) { Some(e) => e.clone().mapErr(noMemory)?, null => email }), name,", 0),
]
SECRETS = [
    ("auth: provider: one secret for all", "text.extend(use.bytes())?;", "", 0),
    ("auth: provider: secrets of nobody", "text.extend(token.bytes())?;", "", 0),
]

AUTH = [
    ("auth: an unknown address is answered at once", "            (await this.passwords.pretend(password)).mapErr(hashing)?;\n            await this.note", "            await this.note", 0),
    ("auth: no password is answered at once", "                (await this.passwords.pretend(password)).mapErr(hashing)?;\n", "", 0),
    ("auth: any password is right", "Checked.Wrong => { return Ok(false); }", "Checked.Wrong => { return Ok(true); }", 0),
    ("auth: an old hash is kept", "if (await this.passwords.hash(password) is Ok(fresh)) {", "if (false && await this.passwords.hash(password) is Ok(fresh)) {", 0),
    ("auth: accounts are not throttled", "if (wait == 0) {", "if (false) {", 0),
    ("auth: addresses are not throttled", "if (client.address.length == 0) {", "if (true) {", 0),
    ("auth: a login gives no tries back", "await this.forget(\"login to\", user.email.view());", "", 0),
    ("auth: a new password gives no tries back", '        await this.forget("login to", user.email.view());\n        if (before', "        if (before", 0),
    ("auth: a login does not wait", "return Ok(LoginResult.Wait(wait));", "", 0),
    ("auth: confirming does not wait", "return Ok(LoginResult.Wait(wait));", "", 1),
    ("auth: changing does not wait", "return Ok(PasswordResult.Wait(wait));", "", 0),
    ("auth: a mailbox is flooded", "this.settings.mailsByAccount, now)? > 0) {", "this.settings.mailsByAccount, now)? > 1000000000) {", 0),
    ("auth: signing up again sends a link", "if (signingUp && !unfinished) {", "if (false) {", 0),
    ("auth: a reset makes an account", "if (signingUp && found.isNull()) {", "if (found.isNull()) {", 0),
    ("auth: answers do not take their time", "if (spent < least) {", "if (false) {", 0),
    ("auth: a link lasts a day", "else this.settings.resetMs;", "else this.settings.verifyMs;", 0),
    ("auth: short passwords", "characters < this.settings.passwordLength", "false", 0),
    ("auth: bytes are counted", "for (c in password.chars()) {", "for (c in password.bytes()) {", 0),
    ("auth: a reset is not told", "if (before.passwordHash.isSome()) {", "if (false) {", 0),
    ("auth: a first password is told as a change", "if (before.passwordHash.isSome()) {", "if (true) {", 0),
    ("auth: use is not noted", "if (now - session.seenAt >= this.settings.touchMs) {", "if (false) {", 0),
    ("auth: sessions last for ever", "expiresAt: now + this.settings.sessionMs,", "expiresAt: now + 100 * this.settings.sessionMs,", 0),
    ("auth: every login is recent", "this.clock.now() - session.authenticatedAt < this.settings.recentMs", "true", 0),
    ("auth: confirming proves nothing", "if (!await this.proves(borrow user, password)?) {", "if (false) {", 0),
    ("auth: confirming keeps the token", "(await this.accounts.renewSession(renewal, proof)).mapErr(stored)?", "if ((await this.accounts.touchSession(session.token, now, now + 1000000)).mapErr(stored)?) Opened.Done else Opened.Refused", 0),
    ("auth: logging out does nothing", "let ended = (await this.accounts.endSession(digest)).mapErr(stored)?;", "let ended = true;", 0),
    ("auth: the others go on", "let _ = (await this.accounts.endSessions(own.user, Some(own.token))).mapErr(stored)?;", "", 0),
    ("auth: the present password is not asked", "if (!await this.proves(borrow user, present)?) {", "if (false) {", 0),
    ("auth: a change ends this session", "            Some(renewal),\n            Some(proof),", "            null,\n            Some(proof),", 0),
    ("auth: an address changes without asking", "if (!this.isRecent(borrow session)) {", "if (false) {", 1),
    ("auth: a taken address gets a link", "if (holder.id != session.user) {", "if (false) {", 0),
    ("auth: anybody confirms an address", "if (owner != Some(session.user)) {", "if (false) {", 1),
    ("auth: a link is not asked for", "if (owner != Some(session.user)) {\n                return Ok(MailResult.NeedsLink);", "if (false) {\n                return Ok(MailResult.NeedsLink);", 0),
    ("auth: no link is needed", "if (email.view() != user.email.view() && second.isNull()) {", "if (false) {", 0),
    ("auth: the same address needs a link", "if (email.view() != user.email.view() && second.isNull()) {", "if (second.isNull()) {", 0),
    ("auth: a link to change the address for an old login", "if (!this.isRecent(borrow session)) {", "if (false) {", 0),
    ("auth: links to change the address without end", "if (full > 0) {", "if (false) {", 0),
    ("auth: the old address is not told", "if (after.email.view() != before.email.view()) {", "if (false) {", 0),
    ("auth: a login outlives its password", "createSession(kept, user.epoch, proof)", "createSession(kept, (await this.accounts.userById(user.id)).mapErr(stored)?!.epoch, proof)", 0),
    ("auth: a new address needs a link with a second factor too", " && second.isNull()", "", 0),
    ("auth: a second factor without a key", "if (this.keys.length == 0) {", "if (false) {", 0),
    ("auth: an old login begins a second factor", "if (!this.isRecent(borrow session)) {", "if (false) {", 2),
    ("auth: an old login confirms one", "if (!this.isRecent(borrow session)) {", "if (false) {", 3),
    ("auth: an old login gets recovery codes", "if (!this.isRecent(borrow session)) {", "if (false) {", 4),
    ("auth: an old login turns it off", "if (!this.isRecent(borrow session)) {", "if (false) {", 5),
    ("auth: another's link begins a second factor", "if (owner != Some(session.user)) {", "if (false) {", 1),
    ("auth: a second factor is confirmed for ever", "now + this.settings.setupMs", "now + 100 * this.settings.setupMs", 0),
    ("auth: any code turns it on", "let used = step ?? { return Ok(FactorResult.WrongCode); };", "let used = step ?? 0;", 0),
    ("auth: turning it on is not told", "await this.tellUser(MailKind.SecondFactorOn, session.user)?;", "", 0),
    ("auth: turning it off is not told", "await this.tellUser(MailKind.SecondFactorOff, session.user)?;", "", 0),
    ("auth: only the first key opens", "for (i in 0..this.keys.length) {", "for (i in 0..1usize) {", 0),
    ("auth: codes without a pace", "if (wait > 0) {\n            return Ok(Second.Wait(wait));", "if (false) {\n            return Ok(Second.Wait(wait));", 0),
    ("auth: codes have no end", "takeCodeTry(user.id, this.settings.codesInARow)", "takeCodeTry(user.id, 1000000)", 0),
    ("auth: a wrong code is right", "return Ok(Second.WrongCode);\n    }\n\n    /// What there is", "return Ok(Second.Proven(Proof.Code(now / 30000)));\n    }\n\n    /// What there is", 0),
    ("auth: a wrong code is not noted", "await this.note(EventKind.CodeRefused, Some(user.id), client, now);", "", 1),
    ("auth: a used code is not noted", "await this.note(EventKind.CodeRefused, Some(user.id), client, now);", "", 2),
    ("auth: guessed codes are not told", "if (taken.tries == WRONG_CODES_TOLD) {", "if (false) {", 0),
    ("auth: every wrong code is told", "if (taken.tries == WRONG_CODES_TOLD) {", "if (true) {", 0),
    ("auth: a right code after a provider gives no tries back", "await this.forget(\"code of\", user.email.view());", "", 0),
    ("auth: a right code gives no tries back", "await this.forget(\"code of\", user.email.view());", "", 1),
    ("auth: a recovery code is not told", "if (user.email.clone() is Ok(to)) {", "if (user.email.clone() is Ok(to) && false) {", 0),
    ("auth: the recovery codes left are not told", "mail.codesLeft = left;", "", 0),
    ("auth: the log is empty", "let _ = await this.accounts.record(event);", "", 0),
    ("auth: passkey: a passkey's owner is not looked at", "if (says != Some(passkey.user) || (owner.isSome() && owner != Some(passkey.user))) {", "if (false) {", 0),
    ("auth: passkey: a login takes a passkey that names nobody", "let says = given.user ?? owner;", "let says = if (given.user.isSome()) given.user else Some(passkey.user);", 0),
    # Without " || (owner.isSome() && …)" there, the store still refuses another's passkey: the conformance suite sees to it.
    ("auth: passkey: no signature is looked at", " || !on.reader.signed(passkey.key.view(), borrow given)", "", 0),
    ("auth: passkey: a passkey may become another kind", "given.synced != passkey.synced || ", "", 0),
    ("auth: passkey: refused answers are not noted", "            await this.note(EventKind.PasskeyRefused, owner, client, now);\n", "", 0),
    ("auth: passkey: a copy is not told of", "await this.tellOf(MailKind.PasskeyCopied, user.email.view(), Some(own[i].name.view()))?;", "", 0),
    ("auth: passkey: a copy floods the mailbox", "if (await this.tryKey(\"copied passkey of\", user.email.view(), this.settings.mailsByAccount, now)? > 0) {", "if (false) {", 0),
    ("auth: passkey: questions have no limit", "return Ok(PasskeyResult.Wait(wait));", "", 0),
    ("auth: passkey: answers have no limit", "            return Ok(LoginResult.Wait(wait));\n        }\n        let shown = match (await this.shown(answer, null", "        }\n        let shown = match (await this.shown(answer, null", 0),
    ("auth: passkey: new ones have no limit", "            return Ok(PasskeyResult.Wait(wait));\n        }\n        let read", "        }\n        let read", 0),
    ("auth: every refused login is noted", "if (wait > 0 && await this.tryKey(\"refusals of\", client.address.view(), REFUSALS_NOTED, now)? == 0) {", "if (wait > 0) {", 0),
    ("auth: refused logins are noted for all addresses as one", "\"refusals of\", client.address.view()", "\"refusals of\", \"\"", 0),
    ("auth: passkey: a question has no end", "expiresAt: until };\n        (await", "expiresAt: 9000000000000000 };\n        (await", 0),
    ("auth: passkey: a question for a login says who", "this.question(Asked.LogIn, null, now)", "this.question(Asked.LogIn, Some(Id.fromU64(1)), now)", 0),
    ("auth: passkey: adding needs no recent login", "        if (!this.isRecent(borrow session)) {\n            return Ok(PasskeyResult.LoginAgain);\n        }\n        let called", "        let called", 0),
    ("auth: passkey: beginning needs no recent login", "        if (!this.isRecent(borrow session)) {\n            return Ok(PasskeyResult.LoginAgain);\n        }\n        let wait", "        let wait", 0),
    ("auth: passkey: removing needs no recent login", "        if (!this.isRecent(borrow session)) {\n            return Ok(PasskeyResult.LoginAgain);\n        }\n        let own", "        let own", 0),
    ("auth: passkey: beginning needs no link", "if ((await this.accounts.secondFactor(session.user)).mapErr(stored)?.isNull()) {\n            let digest", "if (false) {\n            let digest", 0),
    ("auth: passkey: beginning takes another's link", "if (owner != Some(session.user)) {\n                return Ok(PasskeyResult", "if (owner.isNull()) {\n                return Ok(PasskeyResult", 0),
    ("auth: passkey: adding is not told", "await this.tellUserOf(MailKind.PasskeyAdded, session.user, passkey.name.view())?;", "", 0),
    ("auth: passkey: adding is not noted", "await this.note(EventKind.PasskeyAdded, Some(session.user), client, now);", "", 0),
    ("auth: passkey: removing is not told", "await this.tellUserOf(MailKind.PasskeyRemoved, session.user, own[i].name.view())?;", "", 0),
    ("auth: passkey: the switch is not told of", "await this.tellUser(MailKind.OnlyPasskeysOn, session.user)?;", "", 0),
    ("auth: passkey: the switch goes and nobody is told", "await this.tellUser(MailKind.OnlyPasskeysOff, session.user)?;", "", 0),
    ("auth: passkey: the switch is not noted", "await this.note(EventKind.OnlyPasskeysOn, Some(session.user), client, now);", "", 0),
    ("auth: passkey: the app goes and takes the switch", "dropSecondFactor(session.user, Some(FactorPart.App))", "dropSecondFactor(session.user, null)", 0),
    ("auth: passkey: a reset removes passkeys unasked", "hash.view(), dropOthers, ", "hash.view(), true, ", 0),
    ("auth: passkey: a name may break a line", "if (b < ' ' || b == 127) {", "if (false) {", 0),
]

SITES = [
    ("site: http is good anywhere", "(!secure && host != \"localhost\" && !host.endsWith(\".localhost\"))", "false", 0),
    ("site: a number is a name", "return letters && last != '.';", "return last != '.';", 0),
    ("site: a domain that ends alike", "if (host.bytes()[host.length - bound.length - 1] != '.') {", "if (false) {", 0),
    ("site: a domain of nobody's", "(bound.indexOf(\".\").isNull() && bound != \"localhost\")", "false", 0),
    ("site: the usual port", "|| port == usual ", "", 0),
    ("site: any other domain", " || !host.endsWith(bound)", "", 0),
]
TEXTS = [
    ("base64url: bits that say nothing", "if (bits >= 6 || held != 0) {", "if (bits >= 6) {", 0),
    ("base64url: a letter too many", "if (bits >= 6 || held != 0) {", "if (held != 0) {", 0),
]
TOTP = [
    ("totp: codes of the present only", "for (step in present - 1..present + 2) {", "for (step in present..present + 1) {", 0),
    ("totp: codes of five steps", "for (step in present - 1..present + 2) {", "for (step in present - 2..present + 3) {", 0),
    ("totp: the tag is not looked at", "mut secret[..], tag)) Some(secret) else null;", "mut secret[..], tag) || true) Some(secret) else null;", 0),
    ("totp: any seal", "if (sealed[0] != SEAL) {", "if (false) {", 0),
    ("totp: a key of any length", "if (text.length != 64) {", "if (text.length < 63) {", 0),
    ("totp: letters are no recovery code's", "if (c == 'O') '0' else if", "if (false) '0' else if", 0),
    ("totp: a recovery code is for every user", "h.update(user.bytes[..]);", "", 0),
    ("totp: the account's name is not escaped", "escape(mut out, email)?;", "out.append(email)?;", 0),
    ("totp: small letters are none", "kept[i] - 32 else kept[i]", "kept[i] else kept[i]", 0),
]

PASSWORD = [
    ("hash: every hash matches", "if (!ConstantTime.equal(hash[0..size], phc.hash.view())) {", "if (false) {", 0),
    ("hash: the stored cost is not used", "await this.derive(phc.cost,", "await this.derive(this.cost,", 0),
    ("hash: no hash is old", "if (present) Checked.Right else Checked.RightButOld", "Checked.Right", 0),
    ("hash: one salt for all", "Random.fill(mut salt[..]).mapErr((e) => HashError.NoRandom)?;", "salt[0] = 1;", 0),
    ("hash: the queue has no end", "if (this.waiting.fetchAdd(1) >= this.queue) {", "if (this.waiting.fetchAdd(1) >= 1000) {", 0),
    ("hash: a turn is not given back", "let _ = this.turns.tryRecv();", "", 0),
]

PHC = [
    ("phc: any memory", "memory > MEMORY_MOST || ", "", 0),
    ("phc: a cut hash", "hash.length < 16 || ", "", 0),
    ("phc: bits left over", "bits == 6 || held & ((1u32 << bits) - 1) != 0", "bits == 6", 0),
    ("phc: text before it", "if (halves.left.length == 0) Some(halves.right) else null", "Some(halves.right)", 0),
    ("phc: signs", "if (c < '0' || c > '9') {", "if (false) {", 0),
]

# (mutations, the file they change, the package whose tests must notice, further arguments of `ceesafec test`)

# The same rules in the SQLite store.
SQLITE_ACCOUNTS = [
    ("sqlite: a taken address fails otherwise", "WHERE id = ?1 OR email = ?2", "WHERE id = ?1 AND ?2 = ?2", 0),
    ("sqlite: a taken id fails otherwise", "WHERE id = ?1 OR email = ?2", "WHERE ?1 = ?1 AND email = ?2", 0),
    ("sqlite: any email is a pattern", "FROM ceeauth_users WHERE email = ?1", "FROM ceeauth_users WHERE email LIKE ?1", 0),
    ("sqlite: setPassword ignores the epoch", "if (present.epoch != epoch) {", "if (false) {", 0),
    ("sqlite: setPassword leaves the epoch", "SET password_hash = ?2, epoch = epoch + 1 WHERE", "SET password_hash = ?2 WHERE", 0),
    ("sqlite: setPassword keeps no session", "dropSessions(c, user, stays)?;", "dropSessions(c, user, null)?;", 0),
    ("sqlite: setPassword keeps every session", "let _ = dropSessions(c, user, stays)?;", "", 0),
    ("sqlite: setPassword leaves reset tokens", "dropToken(c, user, Purpose.ResetPassword)?;", "", 0),
    ("sqlite: disabling leaves the epoch", "disabled = 1, epoch = epoch + 1", "disabled = 1", 0),
    ("sqlite: disabling leaves sessions", "let _ = dropSessions(c, user, null)?;", "", 0),
    ("sqlite: disabling leaves tokens", "dropTokens(c, user)?;", "", 0),
    ("sqlite: disabling leaves invitations", "dropInvitationsBy(c, user, null, Role.Member)?;", "", 0),
    ("sqlite: deleting ignores the last owner", "if (m.role == Role.Owner && !ownedWithout", "if (false && !ownedWithout", 0),
    ("sqlite: deleting leaves sessions", "let _ = dropSessions(c, user, null)?;", "", 1),
    ("sqlite: deleting leaves tokens", "dropTokens(c, user)?;", "", 1),
    ("sqlite: deleting leaves invitations", "dropInvitationsBy(c, user, null, Role.Member)?;", "", 1),
    ("sqlite: a disabled user logs in", "user.disabled || user.epoch != epoch", "user.epoch != epoch", 0),
    ("sqlite: a login from before a change opens", "user.disabled || user.epoch != epoch", "user.disabled", 0),
    ("sqlite: a session idles for ever", "WHERE token = ?1 AND ?2 < idle_until AND ?2 < expires_at", "WHERE token = ?1 AND ?2 < expires_at", 0),
    ("sqlite: a session lives for ever", "WHERE token = ?1 AND ?2 < idle_until AND ?2 < expires_at", "WHERE token = ?1 AND ?2 < idle_until", 0),
    ("sqlite: the list has dead sessions", "WHERE user_id = ?1 AND ?2 < idle_until AND ?2 < expires_at", "WHERE user_id = ?1 AND ?2 = ?2", 0),
    ("sqlite: the list is the wrong way round", "ORDER BY seen_at DESC, rowid", "ORDER BY seen_at, rowid", 0),
    ("sqlite: a disabled user gets a token", "if (user.disabled) {", "if (false) {", 0),
    ("sqlite: a reset token for an old address", "if (t.purpose != Purpose.VerifyEmail) {", "if (false) {", 0),
    ("sqlite: an address changes with no link", "let shown = proof ?? { return Ok(false); };\n            if (", "let shown = proof ?? t.token;\n            if (proof.isSome() && ", 0),
    ("sqlite: an address changes with any link", "tokenOwner(c, shown, Purpose.ChangeEmail, now)", "tokenOwner(c, shown, Purpose.ResetPassword, now)", 0),
    ("sqlite: an address changes with an old link", "tokenOwner(c, shown, Purpose.ChangeEmail, now)", "tokenOwner(c, shown, Purpose.ChangeEmail, 0)", 0),
    ("sqlite: an address changes with another's link", "now)? != Some(t.user)) {", "now)?.isNull()) {", 0),
    ("sqlite: disabling leaves the link to change the address", "dropToken(c, user, Purpose.ChangeEmail)?;", "", 0),
    ("sqlite: an old token stays", "dropToken(c, t.user, t.purpose)?;", "", 0),
    ("sqlite: a token is good for anything", "AND purpose = ?2 AND ?3 < expires_at", "AND ?2 = ?2 AND ?3 < expires_at", 0),
    ("sqlite: a token is good for ever", "AND purpose = ?2 AND ?3 < expires_at", "AND purpose = ?2 AND ?3 = ?3", 0),
    ("sqlite: verifying does not use the token", "dropToken(c, user, Purpose.VerifyEmail)?;", "", 0),
    ("sqlite: verifying takes an address", "if (holder.id != user) {", "if (false) {", 0),
    ("sqlite: resetting leaves the epoch", "password_hash = ?2, epoch = epoch + 1,", "password_hash = ?2,", 0),
    ("sqlite: resetting verifies again", "coalesce(email_verified_at, ?3)", "?3", 0),
    ("sqlite: resetting leaves sessions", "let _ = dropSessions(c, user, null)?;", "", 2),
    ("sqlite: a try is not counted", "DO UPDATE SET until = excluded.until", "DO UPDATE SET until = until", 0),
    ("sqlite: purge leaves idle sessions", "WHERE idle_until <= ?1 OR expires_at <= ?1", "WHERE expires_at <= ?1", 0),
    ("sqlite: purge leaves old sessions", "WHERE idle_until <= ?1 OR expires_at <= ?1", "WHERE idle_until <= ?1", 0),
    ("sqlite: purge takes live tokens", "ceeauth_tokens WHERE expires_at <= ?1", "ceeauth_tokens WHERE ?1 = ?1", 0),
    ("sqlite: purge takes live invitations", "ceeauth_invitations WHERE expires_at <= ?1", "ceeauth_invitations WHERE ?1 = ?1", 0),
    ("sqlite: purge takes live throttles", "ceeauth_throttles WHERE until <= ?1", "ceeauth_throttles WHERE ?1 = ?1", 0),
    ("sqlite: factor: a password changes without proof", "let enough = prove(c, user, p, Asked.Confirm(user))?;", "let enough = Opened.Done;", 0),
    ("sqlite: factor: a session of another is kept", "if (s.user != user) {", "if (false) {", 0),
    ("sqlite: factor: a session opens without proof", "let enough = prove(c, s.user, proof, Asked.LogIn)?;", "let enough = Opened.Done;", 0),
    ("sqlite: factor: disabling leaves the link", "dropToken(c, user, Purpose.SecondFactor)?;", "", 0),
    ("sqlite: factor: disabling leaves the secret to confirm", "dropDraft(c, user)?;", "", 0),
    ("sqlite: factor: deleting leaves it", "let _ = dropSecondFactor(c, user, null)?;", "", 0),
    ("sqlite: factor: a new address needs a link", "if (secondFactor(c, t.user)?.isNull()) {", "if (true) {", 0),
    ("sqlite: purge takes good secrets", "drafts WHERE until <= ?1", "drafts WHERE ?1 = ?1", 0),
    ("sqlite: purge leaves secrets", "drafts WHERE until <= ?1", "drafts WHERE until < 0 AND ?1 = ?1", 0),
    ("sqlite: a new address leaves the links", "dropLinks(c, user)?;", "", 1),
    ("sqlite: a reset leaves the links", "dropLinks(c, user)?;", "", 2),
    ("sqlite: links to add a passkey are left", "return dropToken(c, user, Purpose.AddPasskey);", "return Ok();", 0),
    ("sqlite: passkey: a login takes a question of another kind", "prove(c, s.user, proof, Asked.LogIn)?", "prove(c, s.user, proof, Asked.Confirm(s.user))?", 0),
    ("sqlite: passkey: disabling leaves challenges", "dropChallenges(c, user)?;", "", 0),
    ("sqlite: passkey: deleting leaves passkeys", "dropPasskeys(c, user)?;", "", 0),
    ("sqlite: passkey: deleting leaves challenges", "dropChallenges(c, user)?;", "", 1),
    ("sqlite: passkey: a reset removes passkeys anyway", "if (dropsOthers && ", "if (", 0),
    ("sqlite: passkey: a reset never removes passkeys", "if (dropsOthers && secondFactor(c, user)?.isNull()) {", "if (false) {", 0),
    ("sqlite: passkey: a mailbox removes the passkeys that protect", "if (dropsOthers && secondFactor(c, user)?.isNull()) {", "if (dropsOthers) {", 0),
    ("sqlite: provider: disabling leaves visits", "dropVisits(c, user)?;", "", 0),
    ("sqlite: provider: deleting leaves visits", "dropVisits(c, user)?;", "", 1),
    ("sqlite: provider: deleting leaves identities", "dropIdentities(c, user)?;", "", 0),
    ("sqlite: provider: a reset leaves identities", "dropIdentities(c, user)?;", "", 1),
    ("sqlite: provider: purge leaves visits", "ceeauth_visits WHERE expires_at <= ?1", "ceeauth_visits WHERE expires_at < 0 AND ?1 = ?1", 0),
    ("sqlite: provider: purge takes good visits", "ceeauth_visits WHERE expires_at <= ?1", "ceeauth_visits WHERE ?1 = ?1", 0),
    ("sqlite: passkey: purge leaves challenges", "ceeauth_challenges WHERE expires_at <= ?1", "ceeauth_challenges WHERE expires_at < 0 AND ?1 = ?1", 0),
    ("sqlite: passkey: purge takes good challenges", "ceeauth_challenges WHERE expires_at <= ?1", "ceeauth_challenges WHERE ?1 = ?1", 0),
]
SQLITE_FACTORS = [
    ("sqlite: renewing leaves authenticatedAt", "SET token = ?2, authenticated_at = ?3 WHERE", "SET token = ?2 WHERE", 0),
    ("sqlite: factor: a password is enough", "Opened.NeedsPasskey else Opened.NeedsCode", "Opened.NeedsPasskey else Opened.Done", 0),
    ("sqlite: factor: a code is good twice", "AND step < ?2", "AND step <= ?2", 0),
    ("sqlite: factor: an older code is good", "AND step < ?2", "AND step <> ?2", 0),
    ("sqlite: factor: everybody's codes are used", "WHERE user_id = ?1 AND step < ?2", "WHERE ?1 = ?1 AND step < ?2", 0),
    ("sqlite: factor: a used code is not noted", "SET step = ?2, tries = 0", "SET step = step, tries = 0", 0),
    ("sqlite: factor: a right code gives no tries back", "SET step = ?2, tries = 0", "SET step = ?2", 0),
    ("sqlite: factor: anybody's recovery code is good", "WHERE user_id = ?1 AND code = ?2", "WHERE ?1 = ?1 AND code = ?2", 0),
    ("sqlite: factor: any recovery code is good", "WHERE user_id = ?1 AND code = ?2", "WHERE user_id = ?1 AND ?2 = ?2", 0),
    ("sqlite: factor: a session is renewed without proof", "let enough = prove(c, s.user, proof, Asked.Confirm(s.user))?;", "let enough = Opened.Done;", 0),
    ("sqlite: factor: turning it on from another's session", "WHERE token = ?1 AND user_id = ?4", "WHERE token = ?1 AND ?4 = ?4", 0),
    ("sqlite: factor: turning it on from a dead session", " AND ?3 < idle_until AND ?3 < expires_at", "", 0),
    ("sqlite: factor: turning it off leaves the recovery codes", "dropCodes(c, user)?;", "", 0),
    ("sqlite: factor: everybody's recovery codes end", "FROM ceeauth_recovery_codes WHERE user_id = ?1\"", "FROM ceeauth_recovery_codes WHERE ?1 = ?1\"", 0),
    ("sqlite: factor: turning it on leaves the secret to confirm", "dropDraft(c, user)?;", "", 0),
    ("sqlite: factor: turning it off is everybody's", "ceeauth_second_factors WHERE user_id = ?1\", Args", "ceeauth_second_factors WHERE ?1 = ?1\", Args", 0),
    ("sqlite: factor: any link will do", "tokenOwner(c, token, Purpose.SecondFactor, now)", "tokenOwner(c, token, Purpose.VerifyEmail, now)", 0),
    ("sqlite: factor: an old link will do", "tokenOwner(c, token, Purpose.SecondFactor, now)", "tokenOwner(c, token, Purpose.SecondFactor, 0)", 0),
    ("sqlite: factor: the link is good twice", "dropToken(c, user, Purpose.SecondFactor)?;", "", 0),
    ("sqlite: factor: a second secret fails", "dropDraft(c, user)?;", "", 1),
    ("sqlite: factor: a secret can be confirmed for ever", "WHERE user_id = ?1 AND ?2 < until", "WHERE user_id = ?1 AND ?2 = ?2", 0),
    ("sqlite: factor: another secret is turned on", "!= Some(secret)) {", "is null) {", 0),
    ("sqlite: factor: turning it on leaves the sessions", "let _ = dropSessions(c, user, Some(keep.next))?;", "", 0),
    ("sqlite: factor: everybody's codes are counted", "FROM ceeauth_recovery_codes WHERE user_id = ?1)", "FROM ceeauth_recovery_codes)", 0),
    ("sqlite: factor: tries have no end", "AND tries < ?2", "AND ?2 = ?2", 0),
    ("sqlite: factor: one try too many", "AND tries < ?2", "AND tries <= ?2", 0),
    ("sqlite: factor: tries are not counted", "SET tries = tries + 1", "SET tries = tries", 0),
    ("sqlite: factor: new recovery codes leave the old ones", "dropCodes(c, user)?;", "", 1),
    ("sqlite: factor: recovery codes without it", "if (secondFactor(c, user)?.isNull()) {", "if (false) {", 0),
    ("sqlite: passkey: the switch lets a password in", "if (f.onlyPasskeys.isSome()) Opened.NeedsPasskey else Opened.NeedsCode", "Opened.NeedsCode", 0),
    ("sqlite: passkey: the switch lets a code in", "if (secondFactor(c, user)? is Some(f) && f.onlyPasskeys.isSome()) {", "if (false) {", 0),
    ("sqlite: passkey: the app goes and takes the switch", "if (part != Some(FactorPart.App) && dropOnly(c, user)?) {", "if (dropOnly(c, user)?) {", 0),
    ("sqlite: passkey: a password is let in and the app goes", "if (part != Some(FactorPart.OnlyPasskeys)) {", "if (true) {", 0),
    ("sqlite: passkey: codes go though something is on", "if (secondFactor(c, user)?.isNull()) {\n        dropCodes(c, user)?;\n    }", "dropCodes(c, user)?;", 0),
]
SQLITE_PASSKEYS = [
    ("sqlite: passkey: a passkey needs no challenge", "if (!challengeIs(c, p.challenge, asked, p.now)?) {", "if (false) {", 0),
    ("sqlite: passkey: any challenge will do", "integerAt(borrow r, 0)? == askedNumber(asked) && maybeIdAt(borrow r, 1)? == askedUser(asked)", "true", 0),
    ("sqlite: passkey: a question for one thing does for another", "integerAt(borrow r, 0)? == askedNumber(asked) && ", "", 0),
    ("sqlite: passkey: a question for one user does for another", " && maybeIdAt(borrow r, 1)? == askedUser(asked)", "", 0),
    ("sqlite: passkey: challenges have no end", "WHERE digest = ?1 AND ?2 < expires_at", "WHERE digest = ?1 AND ?2 = ?2", 0),
    ("sqlite: passkey: a challenge is good twice", "dropChallenge(c, p.challenge)?;", "", 0),
    ("sqlite: passkey: anybody's passkey is good", "SELECT counter FROM ceeauth_passkeys WHERE id = ?1 AND user_id = ?2", "SELECT counter FROM ceeauth_passkeys WHERE id = ?1 AND ?2 = ?2", 0),
    ("sqlite: passkey: a counter may go back", "&& counter <= before", "&& false", 0),
    ("sqlite: passkey: a counter may stand still", "&& counter <= before", "&& counter < before", 0),
    ("sqlite: passkey: no counter is a copy", "(before != 0 || counter != 0) && ", "", 0),
    ("sqlite: passkey: a counter may go back to none", "(before != 0 || counter != 0)", "counter != 0", 0),
    ("sqlite: passkey: the counter is not kept", "SET counter = ?2,", "SET counter = counter + 0 * ?2,", 0),
    ("sqlite: passkey: everybody's counter changes", "used_at = ?4 WHERE id = ?1", "used_at = ?4 WHERE ?1 = ?1", 0),
    ("sqlite: passkey: everybody's challenges end", "FROM ceeauth_challenges WHERE user_id = ?1", "FROM ceeauth_challenges WHERE ?1 = ?1", 0),
    ("sqlite: passkey: everybody's passkeys go", "DELETE FROM ceeauth_passkeys WHERE user_id = ?1", "DELETE FROM ceeauth_passkeys WHERE ?1 = ?1", 0),
    ("sqlite: passkey: everybody's switch goes", "DELETE FROM ceeauth_only_passkeys WHERE user_id = ?1", "DELETE FROM ceeauth_only_passkeys WHERE ?1 = ?1", 0),
    ("sqlite: passkey: everybody's are counted", "SELECT count(*) FROM ceeauth_passkeys WHERE user_id = ?1", "SELECT count(*) FROM ceeauth_passkeys WHERE ?1 = ?1", 0),
    ("sqlite: passkey: one is added without a session", "if (s.user != user) {\n        return Ok(PasskeyAdded.Refused);", "if (false) {\n        return Ok(PasskeyAdded.Refused);", 0),
    ("sqlite: passkey: one is added without a link", "if (secondFactor(c, user)?.isNull()) {", "if (false) {", 0),
    ("sqlite: passkey: who is protected needs a link", "if (secondFactor(c, user)?.isNull()) {", "if (true) {", 0),
    ("sqlite: passkey: one is added with another link", "tokenOwner(c, shown, Purpose.AddPasskey, now)?", "tokenOwner(c, shown, Purpose.SecondFactor, now)?", 0),
    ("sqlite: passkey: one is added with another's link", "? != Some(user)) {", "?.isNull()) {", 0),
    ("sqlite: passkey: two users have one", "if (taken.isSome()) {", "if (false) {", 0),
    ("sqlite: passkey: one too many", ">= most as i64", "> most as i64", 0),
    ("sqlite: passkey: one is added to any question", "challengeIs(c, challenge, Asked.Add(user), now)?", "challengeIs(c, challenge, Asked.Confirm(user), now)?", 0),
    ("sqlite: passkey: a link adds two", "dropToken(c, user, Purpose.AddPasskey)?;", "", 0),
    ("sqlite: passkey: a question adds two", "dropChallenge(c, challenge)?;", "", 0),
    ("sqlite: passkey: the list is everybody's", "WHERE user_id = ?1 ORDER BY created_at, id", "WHERE ?1 = ?1 ORDER BY created_at, id", 0),
    ("sqlite: passkey: the list has the newest first", "ORDER BY created_at, id", "ORDER BY created_at DESC, id", 0),
    ("sqlite: passkey: the list is in no order", "ORDER BY created_at, id", "ORDER BY created_at, id DESC", 0),
    ("sqlite: passkey: anybody removes it", "SELECT 1 FROM ceeauth_passkeys WHERE id = ?1 AND user_id = ?2", "SELECT 1 FROM ceeauth_passkeys WHERE id = ?1 AND ?2 = ?2", 0),
    ("sqlite: passkey: the last one goes", " && passkeysHad(c, user)? == 1) {", " && false) {", 0),
    ("sqlite: passkey: the last one always stays", "secondFactor(c, user)? is Some(f) && f.onlyPasskeys.isSome() && ", "", 0),
    ("sqlite: passkey: removing one leaves the sessions", "let _ = dropSessions(c, user, keep)?;", "", 0),
    ("sqlite: passkey: the switch without a passkey", "let enough = provePasskey(c, user, proof, Asked.Confirm(user))?;", "let enough = Opened.Done;", 0),
    ("sqlite: passkey: the switch from another's session", "if (s.user != user) {\n        return Ok(Opened.Refused);", "if (false) {\n        return Ok(Opened.Refused);", 0),
    ("sqlite: passkey: the switch leaves the sessions", "let _ = dropSessions(c, user, Some(keep.next))?;", "", 0),
    ("sqlite: passkey: the switch leaves the token", "let _ = renew(c, user, keep)?;\n    let _ = dropSessions(c, user, Some(keep.next))?;", "let _ = dropSessions(c, user, Some(keep.token))?;", 0),
    ("sqlite: passkey: the switch leaves the old codes", "dropCodes(c, user)?;", "", 0),
    ("sqlite: passkey: the switch gives no codes", "putCodes(c, user, codes)?;", "", 0),
]
SQLITE_PROVIDERS = [
    ("sqlite: provider: any visit is good", "if (integerAt(borrow r, 0)? != askedNumber(asked) || maybeIdAt(borrow r, 1)? != askedUser(asked)) {", "if (false) {", 0),
    ("sqlite: provider: whoever came back is good", "ON i.issuer = v.issuer AND i.subject = v.subject", "ON v.issuer IS NOT NULL", 0),
    ("sqlite: provider: anybody's identity is good", "AND i.user_id = ?3 AND", "AND ?3 = ?3 AND", 0),
    ("sqlite: provider: a visit has no end", "?4 < v.expires_at", "?4 = ?4", 0),
    ("sqlite: provider: it stands for a second factor", "Beside.Nothing => Proof.Password,", "Beside.Nothing => { return Ok(Opened.Done); }", 0),
    ("sqlite: provider: a visit logs in twice", "dropVisit(c, p.visit)?;", "", 0),
    ("sqlite: provider: its use is not noted", "SET used_at = ?2 WHERE id = ?1", "SET used_at = used_at WHERE id = ?1 AND ?2 = ?2", 0),
    ("sqlite: provider: everybody's visits end", "FROM ceeauth_visits WHERE user_id = ?1", "FROM ceeauth_visits WHERE ?1 = ?1", 0),
    ("sqlite: provider: everybody's identities go", "DELETE FROM ceeauth_identities WHERE user_id = ?1", "DELETE FROM ceeauth_identities WHERE ?1 = ?1", 0),
    ("sqlite: provider: somebody comes back twice", "AND issuer IS NULL AND ?5", "AND ?5", 0),
    ("sqlite: provider: somebody comes back too late", "AND ?5 < expires_at", "AND ?5 = ?5", 0),
    ("sqlite: provider: a second link is kept", "AND link IS NULL AND ?4", "AND ?4", 0),
    ("sqlite: provider: a link before anybody is back", "AND issuer IS NOT NULL AND link", "AND link", 0),
    ("sqlite: provider: a disabled user connects", "if (user.disabled || !same) {", "if (!same) {", 0),
    ("sqlite: provider: anybody connects", "if (user.disabled || !same) {", "if (user.disabled) {", 0),
    ("sqlite: provider: a mailbox connects beside a second factor", "        if (second) {\n            return Ok(IdentityConnected.NeedsSession);\n        }\n", "", 0),
    ("sqlite: provider: another's session connects", "if (v.asked != Asked.Add(owner) || s.user != owner) {", "if (v.asked != Asked.Add(owner)) {", 0),
    ("sqlite: provider: another visit connects", "if (v.asked != Asked.Add(owner) || s.user != owner) {", "if (s.user != owner) {", 0),
    ("sqlite: provider: any link connects", "Some(l.token) == link && ", "", 0),
    ("sqlite: provider: a link to an old address connects", " && l.email.view() == user.email.view()", "", 0),
    ("sqlite: provider: one too many", "if (had >= most as i64) {", "if (had > most as i64) {", 0),
    ("sqlite: provider: the mailbox is not verified", "SET email_verified_at = coalesce(email_verified_at, ?2)", "SET email_verified_at = email_verified_at, epoch = epoch + 0 * ?2", 0),
    ("sqlite: provider: it is verified again", "coalesce(email_verified_at, ?2)", "?2", 0),
    ("sqlite: provider: a link is good twice", "SET link = NULL, link_email = NULL WHERE", "SET link = link WHERE", 0),
    ("sqlite: provider: a visit connects twice", "    } else {\n        dropVisit(c, browser)?;\n    }", "    }", 0),
    ("sqlite: provider: the list is everybody's", "WHERE user_id = ?1 ORDER BY created_at, id", "WHERE ?1 = ?1 ORDER BY created_at, id", 0),
    ("sqlite: provider: anybody removes it", "WHERE id = ?1 AND user_id = ?2", "WHERE id = ?1 AND ?2 = ?2", 0),
    ("sqlite: provider: removing leaves the sessions", "let _ = dropSessions(c, user, keep)?;", "", 0),
]
SQLITE_ORGANIZATIONS = [
    ("sqlite: a page begins with the last", "AND user_id > ?2 ORDER BY", "AND user_id >= ?2 ORDER BY", 0),
    ("sqlite: members in no order", "ORDER BY user_id LIMIT ?3", "ORDER BY user_id DESC LIMIT ?3", 0),
    ("sqlite: a disabled member manages", "if (!enabled(c, who)?) {", "if (false) {", 0),
    ("sqlite: everyone manages", "if (m.role.manages(role)) Change.Done else Change.Forbidden", "Change.Done", 0),
    ("sqlite: any member is an owner", "AND m.role = ?3 AND m.user_id <> ?2", "AND ?3 = ?3 AND m.user_id <> ?2", 0),
    ("sqlite: a disabled owner counts", "AND u.disabled = 0 LIMIT 1", "LIMIT 1", 0),
    ("sqlite: the one who leaves counts", "AND m.role = ?3 AND m.user_id <> ?2", "AND m.role = ?3 AND ?2 = ?2", 0),
    ("sqlite: every invitation goes", "if (role.manages(offered)) {", "if (false) {", 0),
    ("sqlite: invitations go everywhere", "(?3 IS NULL OR organization_id = ?3)", "(?3 IS NULL OR ?3 = ?3)", 0),
    ("sqlite: a disabled user founds", "|| !enabled(c, owner)?", "", 0),
    ("sqlite: anyone deletes an organisation", "may(c, id, by, Role.Owner)?", "may(c, id, by, Role.Member)?", 0),
    ("sqlite: anyone gives any role", "let mayGive = may(c, organization, by, role)?;", "let mayGive = Change.Done;", 0),
    ("sqlite: anyone takes any role", "let mayTake = may(c, organization, by, m.role)?;", "let mayTake = Change.Done;", 0),
    ("sqlite: the last owner steps down", "role != Role.Owner && !ownedWithout(c, organization, user)?", "false", 0),
    ("sqlite: a new role keeps invitations", "dropInvitationsBy(c, user, Some(organization), role)?;", "", 0),
    ("sqlite: a disabled user leaves", "by == Some(user) && enabled(c, user)?", "by == Some(user)", 0),
    ("sqlite: nobody leaves", "by == Some(user) && enabled(c, user)?", "false", 0),
    ("sqlite: the last owner leaves", "if (m.role == Role.Owner && !ownedWithout", "if (false && !ownedWithout", 0),
    ("sqlite: who leaves keeps invitations", "dropInvitationsBy(c, user, Some(organization), Role.Member)?;", "", 0),
    ("sqlite: who leaves can come back", "AND email = (SELECT email FROM ceeauth_users WHERE id = ?2)", "AND ?2 IS NULL", 0),
    ("sqlite: who leaves joins nothing else", "WHERE organization_id = ?1 AND email = (SELECT", "WHERE ?1 = ?1 AND email = (SELECT", 0),
    ("sqlite: an old invitation is good", "WHERE token = ?1 AND ?2 < expires_at", "WHERE token = ?1 AND ?2 = ?2", 0),
    ("sqlite: the list has old invitations", "WHERE organization_id = ?1 AND ?2 < expires_at", "WHERE organization_id = ?1 AND ?2 = ?2", 0),
    ("sqlite: invitations in no order", "ORDER BY email", "ORDER BY email COLLATE NOCASE", 0),
    ("sqlite: an address not verified joins", "u.disabled || u.emailVerifiedAt.isNull()", "u.disabled", 0),
    ("sqlite: a disabled user joins", "u.disabled || u.emailVerifiedAt.isNull()", "u.emailVerifiedAt.isNull()", 0),
    ("sqlite: anyone uses an invitation", " || u.email.view() != i.email.view()", "", 0),
    ("sqlite: an invitation is used twice", "dropInvitation(c, i.organization, i.email.view())?;", "", 1),
]
SQLITE_STORE = [
    ("sqlite: plain BEGIN", '"BEGIN IMMEDIATE"', '"BEGIN"', 0),
    ("sqlite: a failure is committed", "if (result.isOk()) {", "if (true) {", 0),
    ("sqlite: foreign keys are off", "; PRAGMA foreign_keys = ON", "", 0),
    ("sqlite: a missing file is made", "if (File.kind(name.view()) is Ok(null)) {", "if (false) {", 0),
    ("sqlite: open takes any tables", "known(mut c)?;", "", 0),
    ("sqlite: upgrade replaces any hash", "WHERE id = ?1 AND password_hash = ?2", "WHERE id = ?1 AND ?2 = ?2", 0),
    ("sqlite: touch takes seenAt back", "seen_at = max(seen_at, ?2)", "seen_at = ?2", 0),
    ("sqlite: touch takes idleUntil back", "idle_until = max(idle_until, ?3)", "idle_until = ?3", 0),
    ("sqlite: touch wakes a dead session", "WHERE token = ?1 AND ?2 < idle_until AND ?2 < expires_at", "WHERE token = ?1", 0),
    ("sqlite: anyone ends a session", "WHERE id = ?1 AND user_id = ?2", "WHERE id = ?1 AND ?2 = ?2", 0),
    ("sqlite: events in the wrong order", "WHERE user_id = ?1 ORDER BY id DESC", "WHERE user_id = ?1 ORDER BY id", 0),
    ("sqlite: purgeEvents takes one too many", "WHERE at < ?1", "WHERE at <= ?1", 0),
]
SQLITE_SCHEMA = [
    ("sqlite: a migration without a transaction", 'c.executeScript("BEGIN IMMEDIATE").mapErr(unopened)?;', "", 0),
    ("sqlite: newer tables are migrated", "if (from > ours) {", "if (false) {", 0),
    ("sqlite: newer tables are opened", "return if (version > ours) Err(OpenError.NewSchema(version)) else Ok();", "return Ok();", 0),
    ("sqlite: older tables are opened", "if (version < ours) {", "if (false) {", 0),
]

# The PostgreSQL store does the same with other SQL. What is in `others` is not the same there: another change, or None for
# one that has no place in it.
def for_postgres(mutations, others):
    def sql(t):
        t = re.sub(r"\?(\d)", r"$\1", t)
        return re.sub(r"(?<![\w.])(dropSessions|dropTokens?|dropInvitationsBy|dropInvitation|ownedWithout|enabled|may|"
                      r"prove|provePasskey|challengeIs|passkeysHad|liveSession|tokenOwner|renew|putCodes|dropLinks|"
                      r"dropPasskeys|dropIdentities|dropVisits?|dropChallenges?|dropOnly|dropApp|secondFactor|dropSecondFactor|dropDraft|dropCodes)\(c,",
                      r"await \1(c,", t)
    out = []
    for name, old, new, nth in mutations:
        short = name.removeprefix("sqlite: ")
        change = others.pop(short, (sql(old), sql(new)))
        if change:
            out.append((f"postgres: {short}", *change, nth))
    assert not others, others
    return out


POSTGRES_ACCOUNTS = for_postgres(SQLITE_ACCOUNTS, {
    "a taken address fails otherwise": ("WHERE id = $1 OR email = $2", "WHERE id = $1 AND $2::text = $2"),
    "disabling leaves the epoch": ("disabled = true, epoch = epoch + 1", "disabled = true"),
    "the list is the wrong way round": ("ORDER BY seen_at DESC,", "ORDER BY seen_at,"),
    "deleting ignores the last owner": ("if (m.role == Role.Owner && !await ownedWithout", "if (false && !await ownedWithout"),
    "a try is not counted": ("SET until = $3 WHERE key = $1 AND until = $2", "SET until = $2 WHERE key = $1 AND $3 = $3"),
    **{f"purge {what}": None for what in ("leaves idle sessions", "leaves old sessions", "takes live tokens",
                                          "takes live invitations", "takes live throttles", "takes good secrets",
                                          "leaves secrets")},
    "passkey: purge leaves challenges": None,
    "passkey: purge takes good challenges": None,
    "provider: purge leaves visits": None,
    "provider: purge takes good visits": None,
}) + [
    ("postgres: a try that others took is taken", "WHERE key = $1 AND until = $2", "WHERE key = $1 AND $2 = $2", 0),
]
POSTGRES_FACTORS = for_postgres(SQLITE_FACTORS, {
    # A parameter has to have a type, which only its use gives it.
    "factor: everybody's codes are used": ("WHERE user_id = $1 AND step < $2", "WHERE $1::uuid = $1 AND step < $2"),
    "factor: anybody's recovery code is good": ("WHERE user_id = $1 AND code = $2", "WHERE $1::uuid = $1 AND code = $2"),
    "factor: any recovery code is good": ("WHERE user_id = $1 AND code = $2", "WHERE user_id = $1 AND $2::bytea = $2"),
    "factor: turning it on from another's session": ("WHERE token = $1 AND user_id = $4", "WHERE token = $1 AND $4::uuid = $4"),
    "factor: everybody's recovery codes end": ('FROM ceeauth_recovery_codes WHERE user_id = $1"', 'FROM ceeauth_recovery_codes WHERE $1::uuid = $1"'),
    "factor: turning it off is everybody's": ('ceeauth_second_factors WHERE user_id = $1", Args', 'ceeauth_second_factors WHERE $1::uuid = $1", Args'),
    "factor: a secret can be confirmed for ever": ("WHERE user_id = $1 AND $2 < until", "WHERE user_id = $1 AND $2::bigint = $2"),
    "factor: tries have no end": ("AND tries < $2", "AND $2::bigint = $2"),
})
POSTGRES_PASSKEYS = for_postgres(SQLITE_PASSKEYS, {
    "passkey: any challenge will do": ("integerAt(borrow r, 0, 0)? == askedNumber(asked) && maybeIdAt(borrow r, 0, 1)? == askedUser(asked)", "true"),
    "passkey: a question for one thing does for another": ("integerAt(borrow r, 0, 0)? == askedNumber(asked) && ", ""),
    "passkey: a question for one user does for another": (" && maybeIdAt(borrow r, 0, 1)? == askedUser(asked)", ""),
    "passkey: challenges have no end": ("WHERE digest = $1 AND $2 < expires_at", "WHERE digest = $1 AND $2::bigint = $2"),
    "passkey: anybody's passkey is good": ("WHERE id = $1 AND user_id = $2", "WHERE id = $1 AND $2::uuid = $2"),
    "passkey: everybody's counter changes": ("used_at = $4 WHERE id = $1", "used_at = $4 WHERE $1::uuid = $1"),
    "passkey: everybody's challenges end": ("FROM ceeauth_challenges WHERE user_id = $1", "FROM ceeauth_challenges WHERE $1::uuid = $1"),
    "passkey: everybody's passkeys go": ("DELETE FROM ceeauth_passkeys WHERE user_id = $1", "DELETE FROM ceeauth_passkeys WHERE $1::uuid = $1"),
    "passkey: everybody's switch goes": ("DELETE FROM ceeauth_only_passkeys WHERE user_id = $1", "DELETE FROM ceeauth_only_passkeys WHERE $1::uuid = $1"),
    "passkey: everybody's are counted": ("SELECT count(*) FROM ceeauth_passkeys WHERE user_id = $1", "SELECT count(*) FROM ceeauth_passkeys WHERE $1::uuid = $1"),
    "passkey: the list is everybody's": ("WHERE user_id = $1 ORDER BY created_at, id", "WHERE $1::uuid = $1 ORDER BY created_at, id"),
    "passkey: anybody removes it": ("SELECT 1 FROM ceeauth_passkeys WHERE id = $1 AND user_id = $2", "SELECT 1 FROM ceeauth_passkeys WHERE id = $1 AND $2::uuid = $2"),
})
POSTGRES_PROVIDERS = for_postgres(SQLITE_PROVIDERS, {
    "provider: any visit is good": ("if (integerAt(borrow r, 0, 0)? != askedNumber(asked) || maybeIdAt(borrow r, 0, 1)? != askedUser(asked)) {", "if (false) {"),
    "provider: anybody's identity is good": ("AND i.user_id = $3 AND", "AND $3::uuid = $3 AND"),
    "provider: a visit has no end": ("$4 < v.expires_at", "$4::bigint = $4"),
    "provider: its use is not noted": ("SET used_at = $2 WHERE id = $1", "SET used_at = used_at WHERE id = $1 AND $2::bigint = $2"),
    "provider: everybody's visits end": ("FROM ceeauth_visits WHERE user_id = $1", "FROM ceeauth_visits WHERE $1::uuid = $1"),
    "provider: everybody's identities go": ("DELETE FROM ceeauth_identities WHERE user_id = $1", "DELETE FROM ceeauth_identities WHERE $1::uuid = $1"),
    "provider: somebody comes back too late": ("AND $5 < expires_at", "AND $5::bigint = $5"),
    "provider: the mailbox is not verified": ("SET email_verified_at = coalesce(email_verified_at, $2)", "SET email_verified_at = email_verified_at, epoch = epoch + 0 * $2::bigint"),
    "provider: the list is everybody's": ("WHERE user_id = $1 ORDER BY created_at, id", "WHERE $1::uuid = $1 ORDER BY created_at, id"),
    "provider: anybody removes it": ("WHERE id = $1 AND user_id = $2", "WHERE id = $1 AND $2::uuid = $2"),
})
POSTGRES_ORGANIZATIONS = for_postgres(SQLITE_ORGANIZATIONS, {
    "a page begins with the last": ("user_id > $2::uuid)", "user_id >= $2::uuid)"),
    "a disabled owner counts": ("AND NOT u.disabled LIMIT 1", "LIMIT 1"),
    "the last owner leaves": ("if (m.role == Role.Owner && !await ownedWithout", "if (false && !await ownedWithout"),
    "invitations go everywhere": ("($3::uuid IS NULL OR organization_id = $3::uuid)", "($3::uuid IS NULL OR $3::uuid = $3::uuid)"),
    "invitations in no order": ("ORDER BY email", 'ORDER BY email COLLATE \\"en_US\\"'),
})
POSTGRES_STORE = [(name.replace("purgeEvents takes one too many", "purgeEvents takes too many"), old, new, nth)
                  for name, old, new, nth in for_postgres(SQLITE_STORE[5:], {
    "upgrade replaces any hash": ("WHERE id = $1 AND password_hash = $2", "WHERE id = $1 AND $2::text = $2"),
    "touch takes seenAt back": ("seen_at = greatest(seen_at, $2)", "seen_at = $2"),
    "touch takes idleUntil back": ("idle_until = greatest(idle_until, $3)", "idle_until = $3"),
})] + [
    ("postgres: open takes any tables", "await known(l.connection())?;", "", 0),
    ("postgres: open connects to anything", "trusted(borrow config, trust)?;", "", 0),
    ("postgres: migrate connects to anything", "trusted(config, trust)?;", "", 0),
    ("postgres: a try is refused to nobody", "Err(wait) => { return Ok(wait); }", "Err(wait) => { return Ok(0); }", 0),
    ("postgres: purge leaves idle sessions", "WHERE idle_until <= $1 OR expires_at <= $1", "WHERE expires_at <= $1", 0),
    ("postgres: purge leaves old sessions", "WHERE idle_until <= $1 OR expires_at <= $1", "WHERE idle_until <= $1", 0),
    ("postgres: purge takes live tokens", "ceeauth_tokens WHERE expires_at <= $1", "ceeauth_tokens WHERE $1 = $1", 0),
    ("postgres: purge takes live invitations", "ceeauth_invitations WHERE expires_at <= $1", "ceeauth_invitations WHERE $1 = $1", 0),
    ("postgres: purge takes good secrets", "drafts WHERE until <= $1", "drafts WHERE $1 = $1", 0),
    ("postgres: purge leaves secrets", "drafts WHERE until <= $1", "drafts WHERE until < 0 AND $1 = $1", 0),
    ("postgres: passkey: purge leaves challenges", "challenges WHERE expires_at <= $1", "challenges WHERE expires_at < 0 AND $1 = $1", 0),
    ("postgres: provider: purge leaves visits", "visits WHERE expires_at <= $1", "visits WHERE expires_at < 0 AND $1 = $1", 0),
    ("postgres: provider: purge takes good visits", "visits WHERE expires_at <= $1", "visits WHERE $1 = $1", 0),
    ("postgres: passkey: purge takes good challenges", "challenges WHERE expires_at <= $1", "challenges WHERE $1 = $1", 0),
    ("postgres: purge takes live throttles", "ceeauth_throttles WHERE until <= $1", "ceeauth_throttles WHERE $1 = $1", 0),
]
POSTGRES_RUN = [
    ("postgres: the default isolation", "ISOLATION LEVEL SERIALIZABLE", "ISOLATION LEVEL READ COMMITTED", 0),
    ("postgres: a snapshot only", "ISOLATION LEVEL SERIALIZABLE", "ISOLATION LEVEL REPEATABLE READ", 0),
    ("postgres: nothing is tried again", "if (tries == TRIES) {", "if (true) {", 0),
    ("postgres: a lost connection is not replaced", "lost > pool.size()", "true", 0),
    ("postgres: a failure is committed", "if (result.isErr()) {", "if (false) {", 0),
    ("postgres: a lock is waited for without end", "SET LOCAL statement_timeout = 4500; ", "", 0),
    ("postgres: a row added meanwhile is an error", 'if (code == "23505" || code == "23503") {', "if (false) {", 0),
]
POSTGRES_SCHEMA = [
    ("postgres: a migration without a transaction", "BEGIN ISOLATION LEVEL READ COMMITTED; SELECT pg_advisory_xact_lock(7162258842163541108)", "SELECT 1", 0),
    ("postgres: migrations do not wait in line", "; SELECT pg_advisory_xact_lock(7162258842163541108)", "", 0),
    ("postgres: newer tables are migrated", "if (from > truncate<i64>(STEPS.length)) {", "if (false) {", 0),
    ("postgres: newer tables are opened", "return if (version > ours) Err(OpenError.NewSchema(version)) else Ok();", "return Ok();", 0),
    ("postgres: older tables are opened", "if (version < ours) {", "if (false) {", 0),
    ("postgres: any encoding", 'if (name.view() == "UTF8") {', "if (true) {", 0),
    ("postgres: verify-ca is enough", "SslMode.VerifyFull => true,", "SslMode.VerifyFull => true,\n        SslMode.VerifyCa => true,", 0),
    ("postgres: a name that begins as this machine's", 'host == "127.0.0.1"', 'host.startsWith("127.0.0.1")', 0),
    ("postgres: the database's own order", 'email text COLLATE "C" NOT NULL UNIQUE', "email text NOT NULL UNIQUE", 0),
    ("postgres: invitations in the database's own order", 'email text COLLATE "C" NOT NULL,', "email text NOT NULL,", 1),
    ("postgres: issuers in the database's own order", 'issuer text COLLATE "C" NOT NULL', "issuer text NOT NULL", 0),
    ("postgres: subjects in the database's own order", 'subject text COLLATE "C" NOT NULL', "subject text NOT NULL", 0),
]

# The middleware and the routes.
HTTP_SITE = [
    ("http: any http origin is good", "if (!secure && !isLocal(place)) {", "if (false) {", 0),
    ("http: localhost.example.org is local", "(place.startsWith(host) && place.byteAt(host.length) == 58)", "place.startsWith(host)", 0),
    ("http: passkey: passkeys of another origin", "if (auth.passkeySite() is Some(on) && on.origin != origin) {", "if (false) {", 0),
    ("http: the usual port in an origin", " || text == usual) {", ") {", 0),
    ("http: a client behind a proxy is the proxy", "if (this.proxied) ClientAddress.behindProxy(peer, request) else peer", "peer", 0),
    ("http: any client says who it is", "if (this.proxied) ClientAddress.behindProxy(peer, request) else peer", "ClientAddress.behindProxy(peer, request)", 0),
    ("http: the cookie without __Host-", '"__Host-session"', '"session"', 0),
    ("http: the cookie without Secure", "cookie = cookie.withSecure();", "", 0),
    ("http: the cookie ends with the browser", ".withMaxAge(seconds)", "", 0),
    ("http: a WebSocket from anywhere", 'if (reads && !fields.hasToken(HeaderName.Upgrade, "websocket")) {', "if (reads) {", 0),
    ("http: writes from anywhere", 'if (reads && !fields.hasToken(HeaderName.Upgrade, "websocket")) {', "if (true) {", 0),
    ("http: a sibling subdomain passes", 'return site != "same-origin".bytes() && site != "none".bytes();', 'return site == "cross-site".bytes();', 0),
    ("http: a user's own request is refused", ' && site != "none".bytes()', "", 0),
    ("http: any origin passes", "return origin != this.origin.view().bytes();", "return false;", 0),
    ("http: an origin that begins alike passes", "return origin != this.origin.view().bytes();", "return !origin.startsWith(this.origin.view().bytes());", 0),
    ("http: neither field and a cookie", "return Cookies.get(request, this.cookieName()).isSome() ||", "return false && Cookies.get(request, this.cookieName()).isSome() ||", 0),
    ("http: neither field and no cookie", "return Cookies.get(request, this.cookieName()).isSome() ||", "return true ||", 0),
    ("http: IPv4 clients in IPv6 are one", "if (isMapped(b[..])) {", "if (false) {", 0),
    ("http: an IPv6 client has many addresses", "for (i in 0..4usize) {", "for (i in 0..8usize) {", 0),
]
HTTP_GUARD = [
    ("http: middleware lets caches keep", 'exchange.header("cache-control", "no-store".bytes())?;', "", 0),
    ("http: middleware does not look where from", "if (site.suspect(request)) {", "if (false) {", 0),
    ("http: a store that fails is nobody", "await refuseFailure(exchange, e)?;\n            return Ok(Entry.Answered);", "return Ok(Entry.Nobody);", 0),
    ("http: every login is recent", "if (!who.recent) {", "if (false) {", 0),
    ("http: any role will do", "if (rank(m.role) < rank(this.least)) {", "if (false) {", 0),
    ("http: a role has to be the one", "if (rank(m.role) < rank(this.least)) {", "if (m.role != this.least) {", 0),
    ("http: strangers are told of an organisation", 'Ok(null) => { await refuse(exchange, 404, "not-found", "there is no such organisation")?; }', 'Ok(null) => { await refuse(exchange, 403, "role-too-low", "")?; }', 0),
    ("http: owners are admins", "3 => Role.Owner,", "3 => Role.Admin,", 0),
]
HTTP_ROUTES = [
    ("http: routes let caches keep", 'exchange.header("cache-control", "no-store".bytes())?;', "", 0),
    ("http: routes do not look where from", "if (site.suspect(request)) {", "if (false) {", 0),
    ("http: a form is taken for JSON", "if (!isJson(request)) {", "if (false) {", 0),
    ("http: a body of any length", "const BODY_MOST: usize = 8192;", "const BODY_MOST: usize = 1048576;", 0),
    ("http: a body of 4 KiB", "const BODY_MOST: usize = 8192;", "const BODY_MOST: usize = 4096;", 0),
    ("http: logging in leaves the session before", "let _ = await this.site.auth().logout(this.token, this.client);", "", 0),
    ("http: logging out leaves the cookie", 'this.site.setCookie(exchange, this.site.cookieName(), "", 0)?;', "", 0),
    ("http: a token in a body", 'writeId(w, "session", session)?;\n    return', 'writeId(w, "session", session)?;\n    w.key("token")?;\n    w.string(login)?;\n    return', 0),
    ("http: a wait of no seconds", "let seconds = ms / 1000 + 1;", "let seconds = ms / 1000 * 0;", 0),
    ("http: any session is the current one", "w.bool(all[i].id == mine)?;", "w.bool(true)?;", 0),
    ("http: a bad address is told of", '"bad-address"', '"refused"', 0),
    ("http: a login's code is not passed on", "login(email, password, this.text(\"code\"), this.client)", "login(email, password, null, this.client)", 0),
    ("http: a confirmed login's code is not passed on", "confirmLogin(this.token, password, this.text(\"code\"), this.client)", "confirmLogin(this.token, password, null, this.client)", 0),
    ("http: a changed password's code is not passed on", "present, password, this.text(\"code\"), this.client)", "present, password, null, this.client)", 0),
    ("http: the page is not told that a code is needed", "\"needs-code\"", "\"refused\"", 0),
    ("http: a refused code looks like a login", "await stopped(exchange, 403, borrow r)", "await stopped(exchange, 401, borrow r)", 0),
    ("http: recovery codes come without the new cookie", "this.site.admit(exchange, borrow done.login)?;", "", 0),
]
HTTP_ROUTES += [
    ("http: passkey: an answer of 8 KiB", "const ANSWER_MOST: usize = 16384;", "const ANSWER_MOST: usize = 8192;", 0),
    ("http: passkey: an answer of any length", "const ANSWER_MOST: usize = 16384;", "const ANSWER_MOST: usize = 1048576;", 0),
    ("http: passkey: every body is long", "_ => BODY_MOST,", "_ => ANSWER_MOST,", 0),
    ("http: passkey: a login leaves the session before", "Ok(LoginResult.Done(login)) => {\n                await this.leave();", "Ok(LoginResult.Done(login)) => {", 1),
    ("http: passkey: a device need not be unlocked", 'w.key("userVerification")?;\n    w.string("required")?;', 'w.key("userVerification")?;\n    w.string("preferred")?;', 0),
    ("http: passkey: a new one need not be unlocked", 'w.key("userVerification")?;\n    w.string("required")?;', 'w.key("userVerification")?;\n    w.string("preferred")?;', 1),
    ("http: passkey: a new one need not say whose it is", 'w.key("residentKey")?;\n    w.string("required")?;', 'w.key("residentKey")?;\n    w.string("preferred")?;', 0),
    ("http: passkey: the passkeys there are not named", 'w.key("excludeCredentials")?;\n    listKnown(w, q.known.view())?;', 'w.key("excludeCredentials")?;\n    listKnown(w, q.known.view()[0..0])?;', 0),
    ("http: passkey: the user's passkeys are not named", 'w.key("allowCredentials")?;\n    listKnown(w, q.known.view())?;', 'w.key("allowCredentials")?;\n    listKnown(w, q.known.view()[0..0])?;', 0),
    ("http: passkey: a question for an hour", "let left = q.expiresAt - Clock.unixMillis();", "let left = 3600000i64;", 0),
    ("http: passkey: the switch is not told of", "Ok(FactorResult.Done(f)) => f.onlyPasskeys.isSome(),", "Ok(FactorResult.Done(f)) => false,", 0),
    ("http: passkey: the last one is refused as unknown", '"last-passkey"', '"not-found"', 0),
]
HTTP_SITE += [
    ("http: provider: the visit's cookie alone passes", " || Cookies.get(request, this.visitName()).isSome();", ";", 0),
    ("http: provider: the visit's cookie without __Host-", '"__Host-visit"', '"visit"', 0),
    ("http: provider: the page may be another site's", '!path.startsWith("/") || path.startsWith("//")', '!path.startsWith("/")', 0),
    ("http: provider: the page has any characters", "if (c <= ' ' || c > '~' || c == '?' || c == '#' || c == '\\\\') {", "if (false) {", 0),
    ("http: provider: a backslash is no slash", " || c == '\\\\') {", ") {", 0),
]
HTTP_VISITS = [
    ("http: provider: the visit's cookie ends early", "saturatingTruncate<u32>(d.keepMs / 1000)", "900u32", 0),
    ("http: provider: the answer's issuer is lost", 'issuer: decoded(query, "iss")?,', "issuer: null,", 0),
    ("http: provider: the way back leaves the session before", "await this.leave();", "", 0),
    ("http: provider: the way back leaves the visit's cookie", 'this.site.setCookie(exchange, this.site.visitName(), "", 0)?;', "", 0),
    ("http: provider: the code stays in a Referer", 'exchange.header("referrer-policy", "no-referrer".bytes())?;', "", 0),
    ("http: provider: a link leaves the visit's cookie", 'this.site.setCookie(exchange, this.site.visitName(), "", 0)?;', "", 2),
    ("http: provider: connecting leaves the visit's cookie", 'this.site.setCookie(exchange, this.site.visitName(), "", 0)?;', "", 3),
    ("http: provider: an account is not said to be taken", 'ProviderResult.Taken => "taken"', 'ProviderResult.Taken => "refused"', 0),
    ("http: provider: the way back does not tell a wait", 'ProviderResult.Wait(_) => "too-many"', 'ProviderResult.Wait(_) => "refused"', 0),
    ("http: provider: a wait for a code is not told", "ProviderResult.Wait(ms) => await tooMany(exchange, ms),", "ProviderResult.Wait(ms) => await codeRefused(exchange, 403),", 0),
    ("http: provider: a wait is not told", "Ok(ProviderStart.Wait(ms)) => { return await tooMany(exchange, ms); }", "Ok(ProviderStart.Wait(ms)) => { return await providerDown(exchange); }", 0),
]
HTTP_PICTURE = [
    ("http: a picture without a margin", "const QUIET: usize = 4;", "const QUIET: usize = 0;", 0),
    ("http: a picture with a row left out", "for (y in 0..code.size) {", "for (y in 1..code.size) {", 0),
]
CBOR = [
    ("reader: a longer form is taken", "if (value < least) null else Some(", "if (false) null else Some(", 0),
    ("reader: a simple value in a longer form", "if (small == 24 && value < 32) null else", "if (false) null else", 0),
    ("reader: a map has any length", "if (h.value > ENTRIES) {", "if (h.value > 65) {", 0),
    ("reader: a key may be there twice", "if (this.bytes[from[k]..until[k]].equals(this.bytes[from[i]..until[i]])) {", "if (false) {", 0),
    ("reader: a tag is skipped", "if (h.major == 6 || deeper == 0) {", "if (deeper == 0) {", 0),
    ("reader: a text of any bytes", "return StringView.fromUtf8(text).isSome();", "return text.length < 1000000;", 0),
    ("reader: a text is a string of bytes", "if (h.major == 2) this.take(h.value) else null", "if (h.major == 2 || h.major == 3) this.take(h.value) else null", 0),
    ("reader: a value nests a level less", "const DEEPEST: u32 = 8;", "const DEEPEST: u32 = 7;", 0),
    ("reader: a value nests a level more", "const DEEPEST: u32 = 8;", "const DEEPEST: u32 = 9;", 0),
    ("reader: a map has 63 entries", "const ENTRIES: u64 = 64;", "const ENTRIES: u64 = 63;", 0),
]
KEYS = [
    ("reader: a key's kind may be there twice", "if (kind.isSome()) {", "if (false) {", 0),
    ("reader: a key's algorithm may be there twice", "if (algorithm.isSome()) {", "if (false) {", 0),
    ("reader: a key's curve may be there twice", "if (curve.isSome() || first.isSome()) {", "if (false) {", 0),
    ("reader: a key's x may be there twice", "if (second.isSome()) {", "if (false) {", 0),
    ("reader: a key's y may be there twice", "if (third.isSome()) {", "if (false) {", 0),
    ("reader: P-256 of any kind", "if (shape != 2 || curve != Some(1) || ", "if (curve != Some(1) || ", 0),
    ("reader: P-256 on any curve", "if (shape != 2 || curve != Some(1) || ", "if (shape != 2 || ", 0),
    ("reader: P-256 off the curve", " || pointOf(x, y).isNull()) {", ") {", 0),
    ("reader: Ed25519 of any kind", "if (shape != 1 || curve != Some(6) || ", "if (curve != Some(6) || ", 0),
    ("reader: Ed25519 on any curve", "if (shape != 1 || curve != Some(6) || ", "if (shape != 1 || ", 0),
    ("reader: Ed25519 with a y", "curve != Some(6) || third.isSome() || ", "curve != Some(6) || ", 0),
    ("reader: Ed25519 of any length", " || x.length != 32) {\n                    return null;\n                }\n                return Some(Key.Ed25519(x));", ") {\n                    return null;\n                }\n                return Some(Key.Ed25519(x));", 0),
    ("reader: RSA with a third number", "if (shape != 3 || third.isSome() || ", "if (shape != 3 || ", 0),
    ("reader: RSA of any numbers", " || RsaPublicKey.fromComponents(modulus, x).isNull()) {", ") {", 0),
    ("reader: every signature of P-256 is right", "return key.verifyDer(Sha256.of(message)[..], signature);", "return true;", 0),
    ("reader: every signature of Ed25519 is right", "return Ed25519.verify(x, message, signature);", "return true;", 0),
    ("reader: every signature of RSA is right", "return key.verifyPkcs1(RsaHash.Sha256, Sha256.of(message)[..], signature);", "return true;", 0),
]
READER = [
    ("reader: a new passkey has any name", "if (!fresh.name.equals(id.view())) {", "if (false) {", 0),
    ("reader: a login is taken for a new passkey", '"webauthn.create", site', '"webauthn.get", site', 0),
    ("reader: what was done is not looked at", '!is(borrow doc, "type", what) || ', "", 0),
    ("reader: any page may ask", ' || !is(borrow doc, "origin", origin)', "", 0),
    ("reader: a page in a frame may ask", ' || doc.get("topOrigin").isSome()', "", 0),
    ("reader: a page across sites may ask", "crosses.asBool() != Some(false)", "crosses.asBool().isNull()", 0),
    ("reader: whether it crosses is any value", "crosses.asBool() != Some(false)", "crosses.asBool() == Some(true)", 0),
    ("reader: a challenge of any length", "if (challenge.length == 32) Some(", "if (challenge.length < 1000) Some(", 0),
    ("reader: a handle of any length", "if (handle.length != 16) {", "if (handle.length < 16) {", 0),
    ("reader: a login may have a key in it", "if (data.fresh.isSome()) {", "if (false) {", 0),
    ("reader: what the page says is not signed", "signed.extend(Sha256.of(client.view())[..])?;", "", 0),
    ("reader: a stored key with something after it", "return from.atEnd() && known.verify(", "return known.verify(", 0),
    ("reader: an answer of any length", "if (text.length > LONGEST) {", "if (false) {", 0),
    ("reader: an answer nests deeper", "options.maxDepth = 8;", "options.maxDepth = 64;", 0),
    ("reader: a name twice in an answer", "options.rejectDuplicateKeys = true;", "options.rejectDuplicateKeys = false;", 0),
    ("reader: a credential of any type", 'if (!is(doc, "type", "public-key")) {', "if (false) {", 0),
    ("reader: a passkey without a name", "if (id.length == 0 || ", "if (", 0),
    ("reader: a name of any length", " || id.length > NAME_MOST", "", 0),
    ("reader: two names of a passkey differ", " || !raw.view().equals(id.view())", "", 0),
    ("reader: the mark is read", "if (marked) client[3..client.length] else client", "client", 0),
    ("reader: something after the attestation", "if (!whole.skip(DEEPEST) || !whole.atEnd()) {", "if (!whole.skip(DEEPEST)) {", 0),
    ("reader: an attestation is not read as a whole", "if (!whole.skip(DEEPEST) || !whole.atEnd()) {", "if (false) {", 0),
    ("reader: a passkey of any site", " || !bytes[0..32].equals(Sha256.of(site.bytes())[..])", "", 0),
    ("reader: nobody touched the device", "if (!bit(flags, 1) || ", "if (", 0),
    ("reader: nobody unlocked the device", " || !bit(flags, 4)", "", 0),
    ("reader: a backup of what has none", " || (bit(flags, 16) && !bit(flags, 8))", "", 0),
    ("reader: something after what the device says", "if (!from.atEnd()) {\n            return null;\n        }\n        return Some(Device", "return Some(Device", 0),
    ("reader: extensions are not skipped", "if (bit(flags, 128) && !from.skip(DEEPEST)) {", "if (false) {", 0),
    ("reader: the counter without its top", "(bytes[33] as u32) << 24 | ", "", 0),
    ("reader: synced and backed up are one", "synced: bit(flags, 8),", "synced: bit(flags, 16),", 0),
    ("reader: a backup is not told of", "backedUp: bit(flags, 16),", "backedUp: false,", 0),
]
# This one passes the token on, for the mutation above.
HTTP_ROUTES = [m if m[0] != "http: a token in a body" else (m[0], [
    (m[1], m[2]),
    ("fn named(w: borrow mut JsonWriter, user: Id, session: Id)", "fn named(w: borrow mut JsonWriter, user: Id, session: Id, login: StringView)"),
    ("named(mut w, login.session.user, login.session.id)", "named(mut w, login.session.user, login.session.id, login.token.view())"),
], None, 0) for m in HTTP_ROUTES]

OIDC_DOCUMENTS = [
    ("oidc: a name twice in a document", "options.rejectDuplicateKeys = true;", "options.rejectDuplicateKeys = false;", 0),
    ("oidc: anybody's metadata", 'if (textIn(borrow doc, "issuer") != Some(issuer)) {', "if (false) {", 0),
    ("oidc: a token goes anywhere", " || !isAddress(token)", "", 0),
    ("oidc: a browser goes anywhere", "!isAddress(authorization) || ", "", 0),
    ("oidc: keys from anywhere", " || !isAddress(keys)", "", 0),
    ("oidc: http is good for hosts that begin alike", "return next == '/' || next == ':' || next == '?';", "return true;", 0),
    ("oidc: https without a host", "return url.length > 8 && url.byteAt(8) != '/' as u8 && url.byteAt(8) != '?' as u8;", "return true;", 0),
    ("oidc: an address with a fragment", " || c == '#'", "", 0),
    ("oidc: a promise of an issuer is not kept", "saysIssuer: says,", "saysIssuer: false,", 0),
    ("oidc: the secret is never in the form", '"client_secret_post",\n            ) == Some(true)', '"client_secret_post",\n            ) == null', 0),
    ("oidc: a key to encrypt with signs", 'use != "sig"', 'false', 0),
    ("oidc: a key of another algorithm", " && Algorithm.named(given) != Some(algorithm)", " && given.length == 0", 0),
    ("oidc: a key of another curve", 'if (textIn(doc, "crv") != Some("P-256")) {', "if (false) {", 0),
    ("oidc: every RSA signature is right", "return key.verifyPkcs1(RsaHash.Sha256, digest[..], signature);", "return true;", 0),
    ("oidc: every P-256 signature is right", "return key.verify(digest[..], signature);", "return true;", 0),
]
OIDC_TOKEN = [
    ("oidc: what is critical is not looked at", 'if (header.get("crit").isSome()) {', "if (false) {", 0),
    ("oidc: a name of a key that is not looked at", "let same = this.key.isNull() || keys[i].name == this.key;", "let same = true;", 0),
    ("oidc: the first of two keys", "if (found.isSome()) {\n                    return null;\n                }", "", 0),
    ("oidc: a key for any algorithm", "keys[i].algorithm == this.algorithm && same", "same", 0),
    ("oidc: another issuer", 'textIn(c, "iss") != Some(issuer) || ', "", 0),
    ("oidc: another audience", " || !this.isTo(client)", "", 0),
    ("oidc: an audience of several", "all.length == 1 && all[0]", "all.length > 0 && all[0]", 0),
    ("oidc: another party", 'c.get("azp") is Some(party) && party.asStr() != Some(client)', "false", 0),
    ("oidc: any nonce", "if (!ConstantTime.equal(shown.bytes(), nonce.bytes())) {", "if (false) {", 0),
    ("oidc: a token that is over", "until <= now - SKEW || ", "until <= 0 || ", 0),
    ("oidc: a token over at once", "until <= now - SKEW", "until <= now", 0),
    ("oidc: a token of tomorrow", " || since > now + SKEW", "", 0),
    ("oidc: a token of yesterday", " || since < now - AGE_MOST - SKEW", "", 0),
    ("oidc: a login of yesterday", "return proven >= now - FRESH - SKEW;", "return true;", 0),
    ("oidc: a login of yesterday when nobody asks", "if (again && ", "if (", 0),
]
OIDC = [
    ("oidc: a prompt always", "if (again) {", "if (true) {", 0),
    ("oidc: no fresh login", 'put(mut url, "max_age", "0").mapErr(memory)?;', "", 0),
    ("oidc: the challenge is the verifier", 'put(mut url, "code_challenge", challenge.view())', 'put(mut url, "code_challenge", secrets.verifier.view())', 0),
    ("oidc: the answer of another provider", "if (i.view() != p.issuer.view()) {", "if (false) {", 0),
    ("oidc: an issuer that is missing", "if (m.saysIssuer) {", "if (false) {", 0),
    ("oidc: any signature", "token.signedBy(borrow key) && ", "", 0),
    ("oidc: the metadata each time", "isRecent(k.metadataAt, now, KEPT)", "false", 0),
    ("oidc: keys for good", "if (isRecent(at, now, KEPT) && ", "if (", 0),
    ("oidc: keys as often as somebody asks", "if (isRecent(at, now, REREAD)) {", "if (false) {", 0),
    ("oidc: a new key after an hour", "if (isRecent(at, now, REREAD)) {", "if (isRecent(at, now, KEPT)) {", 0),
    ("oidc: a failure is remembered", "k.keysAt = null;", "", 0),
    ("oidc: a token with any status", "if (answer.status == 200) {\n            match (doc)", "if (true) {\n            match (doc)", 0),
    ("oidc: a code that is refused is the provider's fault", 'answer.status == 400 && doc is', "false && doc is", 0),
    ("oidc: every error is the code's", '&& textIn(borrow d, "error") == Some("invalid_grant")', "", 0),
    ("oidc: nothing is escaped", "if (plain) {", "if (true) {", 0),
    ("oidc: metadata with any status", "if (answer.status != 200) {", "if (false) {", 0),
    ("oidc: two of one name", "if (entries[i].provider.name == p.name) {", "if (false) {", 0),
    ("oidc: names: an issuer without TLS", "if (!isAddress(p.issuer.view()) || ", "if (", 0),
    ("oidc: names: one that is a route", 'if (name == "code" || name == "link") {', "if (false) {", 0),
]
SETS = [
    (STORE, "src/memory.cee", "conformance", ["--filter", "theMemoryStoreKeepsTheRules"]),
    (AUTH + AUTH_PROVIDERS, "src/auth.cee", ".", []),
    (SECRETS, "src/providers.cee", ".", []),
    (TOTP, "src/totp.cee", ".", []),
    (SITES, "src/passkeys.cee", ".", []),
    (TEXTS, "src/text.cee", ".", []),
    (PASSWORD, "password/src/hasher.cee", "password", []),
    (PHC, "password/src/phc.cee", "password", []),
    (SQLITE_ACCOUNTS, "sqlite/src/accounts.cee", "sqlite", ["--filter", "theSqliteStoreKeepsTheRules"]),
    (SQLITE_FACTORS, "sqlite/src/factors.cee", "sqlite", ["--filter", "theSqliteStoreKeepsTheRules"]),
    (SQLITE_PASSKEYS, "sqlite/src/passkeys.cee", "sqlite", ["--filter", "theSqliteStoreKeepsTheRules"]),
    (SQLITE_PROVIDERS, "sqlite/src/providers.cee", "sqlite", ["--filter", "theSqliteStoreKeepsTheRules"]),
    (SQLITE_ORGANIZATIONS, "sqlite/src/organizations.cee", "sqlite", ["--filter", "theSqliteStoreKeepsTheRules"]),
    (SQLITE_STORE, "sqlite/src/store.cee", "sqlite", []),
    (SQLITE_SCHEMA, "sqlite/src/schema.cee", "sqlite", []),
    (POSTGRES_ACCOUNTS, "postgres/src/accounts.cee", "postgres", ["--filter", "thePostgresStoreKeepsTheRules"]),
    (POSTGRES_FACTORS, "postgres/src/factors.cee", "postgres", ["--filter", "thePostgresStoreKeepsTheRules"]),
    (POSTGRES_PASSKEYS, "postgres/src/passkeys.cee", "postgres", ["--filter", "thePostgresStoreKeepsTheRules"]),
    (POSTGRES_PROVIDERS, "postgres/src/providers.cee", "postgres", ["--filter", "thePostgresStoreKeepsTheRules"]),
    (POSTGRES_ORGANIZATIONS, "postgres/src/organizations.cee", "postgres", ["--filter", "thePostgresStoreKeepsTheRules"]),
    (POSTGRES_STORE, "postgres/src/store.cee", "postgres", []),
    (POSTGRES_RUN, "postgres/src/run.cee", "postgres", []),
    (POSTGRES_SCHEMA, "postgres/src/schema.cee", "postgres", []),
    (CBOR, "passkey/src/cbor.cee", "passkey", []),
    (KEYS, "passkey/src/key.cee", "passkey", []),
    (READER, "passkey/src/reader.cee", "passkey", []),
    (HTTP_SITE, "http/src/site.cee", "http", []),
    (HTTP_GUARD, "http/src/guard.cee", "http", []),
    (HTTP_ROUTES, "http/src/routes.cee", "http", []),
    (HTTP_VISITS, "http/src/visits.cee", "http", []),
    (OIDC_DOCUMENTS, "oidc/src/documents.cee", "oidc", []),
    (OIDC_TOKEN, "oidc/src/token.cee", "oidc", []),
    (OIDC, "oidc/src/oidc.cee", "oidc", []),
    (HTTP_PICTURE, "http/src/picture.cee", "http", []),
]


def replaced(text, old, new, nth, file):
    at = -1
    for _ in range(nth + 1):
        at = text.find(old, at + 1)
        if at < 0:
            raise SystemExit(f"mutate: not in {file}: {old!r} ({nth})")
    return text[:at] + new + text[at + len(old):]


def reason(out):
    """The first failed test and the line under its header: what was expected."""
    lines = out.splitlines()
    return next((a.split()[1].rstrip(":") + ": " + b.strip() for a, b in zip(lines, lines[1:]) if a.startswith("---- ")), "?")


def outcome(copy, job):
    """What the tests say of one mutation, made in the sources in `copy`."""
    (name, old, new, nth), file, package, more = job
    source = copy / file
    original = source.read_text(encoding="utf-8")
    changed = original
    for a, b in old if isinstance(old, list) else [(old, new)]:
        changed = replaced(changed, a, b, nth, file)
    source.write_text(changed, encoding="utf-8", newline="\n")
    # Without optimisation, which takes a C compiler longer than the tests take.
    plain = "-Od" if sys.platform == "win32" else "-O0"
    try:
        r = subprocess.run(["ceesafec", "test", *more, "--cflag", plain], cwd=copy / package, capture_output=True,
                           text=True, encoding="utf-8", errors="replace")
    finally:
        source.write_text(original, encoding="utf-8", newline="\n")
    return r.stdout + r.stderr


def main():
    wanted = sys.argv[1] if len(sys.argv) > 1 else ""
    survived, broken, ran, skipped, jobs = [], [], 0, [], queue.Queue()
    if wanted == "--places":
        for mutations, file, _, _ in SETS:
            for name, old, new, nth in mutations:
                for a, b in old if isinstance(old, list) else [(old, new)]:
                    text = (ROOT / file).read_text(encoding="utf-8")
                    if text.count(a) <= nth:
                        broken.append(name)
                        print(f"not in {file}, for {name!r}: {a!r} ({nth})")
        print(f"{len(broken)} mutations have no place")
        sys.exit(1 if broken else 0)
    for mutations, file, package, more in SETS:
        for m in mutations:
            if wanted not in m[0]:
                continue
            if package == "http" and sys.platform == "win32":
                skipped.append("httpserver does not build on Windows")
            elif package == "postgres" and "CEEAUTH_PG_PORT" not in os.environ:
                skipped.append("there is no server; use tools/postgres.py")
            else:
                ran += 1
                jobs.put((m, file, package, more))

    said = threading.Lock()

    def work(folder):
        copy = pathlib.Path(folder) / "ceeauth"
        shutil.copytree(ROOT, copy, ignore=shutil.ignore_patterns(".git", "out"))
        while True:
            try:
                job = jobs.get_nowait()
            except queue.Empty:
                return
            name, out = job[0][0], outcome(copy, job)
            with said:
                if ", 0 failed" in out:
                    survived.append(name)
                    verdict = "SURVIVED"
                elif " passed, " in out:
                    verdict = "caught: " + reason(out)
                else:
                    broken.append(name)
                    verdict = "DID NOT BUILD\n" + out[-800:]
                print(f"{name:46} {verdict}", flush=True)

    # Each worker has a copy of its own.
    with tempfile.TemporaryDirectory() as tmp, concurrent.futures.ThreadPoolExecutor() as pool:
        workers = [pathlib.Path(tmp) / str(n) for n in range(int(os.environ.get("MUTATE_JOBS", "4")))]
        for done in [pool.submit(work, w) for w in workers]:
            done.result()
    for reason_not in sorted(set(skipped)):
        print(f"{skipped.count(reason_not)} NOT RUN: {reason_not}")
    print(f"{ran} mutations, {len(survived)} survived, {len(broken)} did not build")
    sys.exit(1 if survived or broken else 0)


main()
