/*
 * Tests for calls as Karoo uses them:
 *  - a secure call that FreeSWITCH answers itself has audio
 *  - the login answers to 407 for the INVITE and for the BYE, with user and password in channel variables
 *  - OPTIONS gets 503 when the session limit is reached
 *  - a call that Karoo holds and resumes offers audio in both directions again
 *  - a call to two destinations, both at once or one after the other, with the bridge commands of Karoo's dialplan
 */

#include <switch.h>
#include <test/switch_test.h>
#include <arpa/inet.h>
#include <poll.h>

#define PROFILE_PORT 53063
#define PEER_PORT 53064
#define SECOND_PORT 53065
#define CALLER_PORT 53066
#define PROFILE_ADDR "127.0.0.1:53063"
#define PEER_ADDR "127.0.0.1:53064"
#define SUITE "AES_CM_128_HMAC_SHA1_80"
#define PEER_SDP "v=0\r\no=peer 1 1 IN IP4 127.0.0.1\r\ns=-\r\nc=IN IP4 127.0.0.1\r\nt=0 0\r\nm=audio 53070 RTP/AVP 0\r\na=rtpmap:0 PCMU/8000\r\n"
#define AUTH_USER "trunkuser"
#define AUTH_PASSWORD "made-up-password"
#define AUTH_REALM "pbx.example.com"

typedef struct {
	char qop[32];
	char nonce[64];
	char cnonce[128];
	char nc[16];
	char response[64];
	char expected[64];
} login_t;

typedef struct {
	int sock;
	login_t login[2];
	int logins;
	switch_bool_t got_ack;
} peer_t;

static int udp_socket(int port, int timeout_sec)
{
	struct sockaddr_in addr = { 0 };
	struct timeval tv = { 0 };
	int sock = socket(AF_INET, SOCK_DGRAM, 0);

	addr.sin_family = AF_INET;
	addr.sin_port = htons(port);
	addr.sin_addr.s_addr = inet_addr("127.0.0.1");
	tv.tv_sec = timeout_sec;
	setsockopt(sock, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));

	if (bind(sock, (struct sockaddr *) &addr, sizeof(addr))) {
		close(sock);
		return -1;
	}

	return sock;
}

static int receive_message(int sock, char *buf, size_t size, struct sockaddr_in *from)
{
	socklen_t len = sizeof(*from);
	ssize_t got = recvfrom(sock, buf, size - 1, 0, (struct sockaddr *) from, &len);

	buf[got > 0 ? got : 0] = '\0';

	return got > 0;
}

/* Copies the lines that start with this header name, with their line ends. */
static void copy_header(const char *msg, const char *name, char *out, size_t size)
{
	const char *line = msg;
	size_t used = 0;

	*out = '\0';

	while ((line = strstr(line, "\r\n"))) {
		const char *end;

		line += 2;
		if (!strncmp(line, "\r\n", 2)) break;
		if (strncasecmp(line, name, strlen(name)) || !(end = strstr(line, "\r\n"))) continue;
		switch_snprintf(out + used, size - used, "%.*s", (int) (end - line + 2), line);
		used += strlen(out + used);
	}
}

/* Reads one parameter of a digest header, with or without quotes. */
static void copy_param(const char *header, const char *name, char *out, size_t size)
{
	const char *p = header;
	size_t len = strlen(name);

	*out = '\0';

	while ((p = strstr(p, name))) {
		if (p > header && (p[-1] == ' ' || p[-1] == ',') && p[len] == '=') {
			p += len + 1;
			if (*p == '"') p++;
			switch_snprintf(out, size, "%.*s", (int) strcspn(p, "\",\r\n"), p);
			return;
		}
		p += len;
	}
}

static void send_response(int sock, const char *msg, struct sockaddr_in *to, const char *status, const char *extra, const char *body)
{
	char via[1024], from[512], to_header[512], call_id[256], cseq[128], out[4096];

	copy_header(msg, "Via:", via, sizeof(via));
	copy_header(msg, "From:", from, sizeof(from));
	copy_header(msg, "To:", to_header, sizeof(to_header));
	copy_header(msg, "Call-ID:", call_id, sizeof(call_id));
	copy_header(msg, "CSeq:", cseq, sizeof(cseq));

	if (!strstr(to_header, "tag=") && strlen(to_header) > 2) {
		to_header[strlen(to_header) - 2] = '\0';
		strncat(to_header, ";tag=peer\r\n", sizeof(to_header) - strlen(to_header) - 1);
	}

	switch_snprintf(out, sizeof(out), "SIP/2.0 %s\r\n%s%s%s%s%s%sContent-Length: %d\r\n\r\n%s",
					status, via, from, to_header, call_id, cseq, extra, (int) strlen(body), body);
	sendto(sock, out, strlen(out), 0, (struct sockaddr *) to, sizeof(*to));
}

static void read_login(const char *msg, const char *method, login_t *login)
{
	char header[1024], uri[256], text[1024], ha1[SWITCH_MD5_DIGEST_STRING_SIZE], ha2[SWITCH_MD5_DIGEST_STRING_SIZE];

	copy_header(msg, "Proxy-Authorization:", header, sizeof(header));
	copy_param(header, "qop", login->qop, sizeof(login->qop));
	copy_param(header, "nonce", login->nonce, sizeof(login->nonce));
	copy_param(header, "cnonce", login->cnonce, sizeof(login->cnonce));
	copy_param(header, "nc", login->nc, sizeof(login->nc));
	copy_param(header, "response", login->response, sizeof(login->response));
	copy_param(header, "uri", uri, sizeof(uri));

	switch_md5_string(ha1, AUTH_USER ":" AUTH_REALM ":" AUTH_PASSWORD, strlen(AUTH_USER ":" AUTH_REALM ":" AUTH_PASSWORD));
	switch_snprintf(text, sizeof(text), "%s:%s", method, uri);
	switch_md5_string(ha2, text, strlen(text));
	switch_snprintf(text, sizeof(text), "%s:%s:%s:%s:auth:%s", ha1, login->nonce, login->nc, login->cnonce, ha2);
	switch_md5_string(login->expected, text, strlen(text));
}

/* The other side of the call. INVITE and BYE each get a 407 first. The nonce for the BYE is new, without stale=true. */
static void *SWITCH_THREAD_FUNC peer_run(switch_thread_t *thread, void *obj)
{
	peer_t *peer = (peer_t *) obj;
	char msg[8192], last_cseq[128] = "", cseq[128], login[1024], extra[512];
	struct sockaddr_in from = { 0 };

	while (peer->logins < 2 && receive_message(peer->sock, msg, sizeof(msg), &from)) {
		const char *method = !strncmp(msg, "INVITE ", 7) ? "INVITE" : !strncmp(msg, "BYE ", 4) ? "BYE" : NULL;
		int i = method && !strcmp(method, "BYE");

		if (!strncmp(msg, "ACK ", 4) && peer->logins == 1) peer->got_ack = SWITCH_TRUE;
		if (!method) continue;

		copy_header(msg, "CSeq:", cseq, sizeof(cseq));
		if (!strcmp(cseq, last_cseq)) continue;
		switch_copy_string(last_cseq, cseq, sizeof(last_cseq));

		copy_header(msg, "Proxy-Authorization:", login, sizeof(login));
		switch_snprintf(extra, sizeof(extra), "nonce=\"nonce-%d\"", i + 1);

		if (!strstr(login, extra)) {
			switch_snprintf(extra, sizeof(extra), "Proxy-Authenticate: Digest realm=\"" AUTH_REALM "\", nonce=\"nonce-%d\", algorithm=MD5, qop=\"auth,auth-int\"\r\n", i + 1);
			send_response(peer->sock, msg, &from, "407 Proxy Authentication Required", extra, "");
			continue;
		}

		read_login(msg, method, &peer->login[i]);
		peer->logins++;
		send_response(peer->sock, msg, &from, "200 OK", i ? "" : "Contact: <sip:peer@" PEER_ADDR ">\r\nContent-Type: application/sdp\r\n", i ? "" : PEER_SDP);
	}

	return NULL;
}

typedef struct {
	int sock;
	int offers;
	char offer[3][2048];
} hold_peer_t;

/* The other side of a call that is held and resumed. It answers the hold with recvonly for the whole session. */
static void *SWITCH_THREAD_FUNC hold_peer_run(switch_thread_t *thread, void *obj)
{
	hold_peer_t *peer = (hold_peer_t *) obj;
	char msg[8192], last_cseq[128] = "", cseq[128], sdp[512];
	struct sockaddr_in from = { 0 };

	while (receive_message(peer->sock, msg, sizeof(msg), &from)) {
		const char *body = strstr(msg, "\r\n\r\n");

		if (!strncmp(msg, "BYE ", 4)) {
			send_response(peer->sock, msg, &from, "200 OK", "", "");
			break;
		}

		copy_header(msg, "CSeq:", cseq, sizeof(cseq));
		if (strncmp(msg, "INVITE ", 7) || !strcmp(cseq, last_cseq) || peer->offers == 3) continue;
		switch_copy_string(last_cseq, cseq, sizeof(last_cseq));

		switch_copy_string(peer->offer[peer->offers++], switch_str_nil(body), sizeof(peer->offer[0]));
		switch_snprintf(sdp, sizeof(sdp), "v=0\r\no=peer 1 %d IN IP4 127.0.0.1\r\ns=-\r\nc=IN IP4 127.0.0.1\r\nt=0 0\r\n%sm=audio 53070 RTP/AVP 0\r\na=rtpmap:0 PCMU/8000\r\n",
						peer->offers, peer->offers == 2 ? "a=recvonly\r\n" : "");
		send_response(peer->sock, msg, &from, "200 OK", "Contact: <sip:peer@" PEER_ADDR ">\r\nContent-Type: application/sdp\r\n", sdp);
	}

	return NULL;
}

typedef struct {
	/* Set by the test: what this destination does with its INVITE. Without both it only rings. */
	int answer_after_msec;
	const char *refuse_reason;
	const char *bye_reason;
	/* Filled by the run. A time of 0 means that it did not happen. */
	int port;
	int sock;
	char invite[8192];
	struct sockaddr_in from;
	switch_time_t invited;
	switch_time_t answered;
	switch_time_t cancelled;
	switch_time_t hung_up;
	switch_bool_t got_ack;
} destination_t;

typedef struct {
	int sock;
	switch_time_t answered;
	switch_time_t ended;
	char bye[8192];
} caller_t;

static void send_to_profile(int sock, const char *msg)
{
	struct sockaddr_in to = { 0 };

	to.sin_family = AF_INET;
	to.sin_port = htons(PROFILE_PORT);
	to.sin_addr.s_addr = inet_addr("127.0.0.1");
	sendto(sock, msg, strlen(msg), 0, (struct sockaddr *) &to, sizeof(to));
}

static void destination_receive(destination_t *dest)
{
	char msg[8192], extra[256];
	struct sockaddr_in from = { 0 };

	if (!receive_message(dest->sock, msg, sizeof(msg), &from)) return;

	if (!strncmp(msg, "INVITE ", 7) && !dest->invited) {
		dest->invited = switch_time_now();
		dest->from = from;
		switch_copy_string(dest->invite, msg, sizeof(dest->invite));

		if (dest->refuse_reason) {
			switch_snprintf(extra, sizeof(extra), "Reason: %s\r\n", dest->refuse_reason);
			send_response(dest->sock, msg, &from, "486 Busy Here", extra, "");
		} else {
			switch_snprintf(extra, sizeof(extra), "Contact: <sip:peer@127.0.0.1:%d>\r\n", dest->port);
			send_response(dest->sock, msg, &from, "180 Ringing", extra, "");
		}
	} else if (!strncmp(msg, "CANCEL ", 7) && !dest->cancelled) {
		dest->cancelled = switch_time_now();
		send_response(dest->sock, msg, &from, "200 OK", "", "");
		send_response(dest->sock, dest->invite, &dest->from, "487 Request Terminated", "", "");
	} else if (!strncmp(msg, "ACK ", 4) && dest->answered) {
		dest->got_ack = SWITCH_TRUE;
	}
}

static void destination_answer(destination_t *dest)
{
	char contact[128];

	dest->answered = switch_time_now();
	switch_snprintf(contact, sizeof(contact), "Contact: <sip:peer@127.0.0.1:%d>\r\nContent-Type: application/sdp\r\n", dest->port);
	send_response(dest->sock, dest->invite, &dest->from, "200 OK", contact, PEER_SDP);
}

/* Sends a BYE, with a Reason only when the test sets one. */
static void destination_hang_up(destination_t *dest)
{
	char from[512], to[512], call_id[256], reason[256] = "", msg[4096];

	dest->hung_up = switch_time_now();
	copy_header(dest->invite, "From:", from, sizeof(from));
	copy_header(dest->invite, "To:", to, sizeof(to));
	copy_header(dest->invite, "Call-ID:", call_id, sizeof(call_id));
	if (strlen(from) < 6 || strlen(to) < 6) return;
	if (dest->bye_reason) switch_snprintf(reason, sizeof(reason), "Reason: %s\r\n", dest->bye_reason);

	switch_snprintf(msg, sizeof(msg),
					"BYE sip:" PROFILE_ADDR " SIP/2.0\r\nVia: SIP/2.0/UDP 127.0.0.1:%d;branch=z9hG4bK-bye-%" SWITCH_TIME_T_FMT "\r\nFrom:%.*s;tag=peer\r\nTo:%s%s"
					"CSeq: 1 BYE\r\nMax-Forwards: 70\r\n%sContent-Length: 0\r\n\r\n",
					dest->port, switch_time_now(), (int) strlen(to) - 5, to + 3, from + 5, call_id, reason);
	send_to_profile(dest->sock, msg);
}

static void caller_receive(caller_t *caller, const char *number)
{
	char msg[8192], from[512], to[512], call_id[256], ack[4096];
	struct sockaddr_in peer = { 0 };

	if (!receive_message(caller->sock, msg, sizeof(msg), &peer)) return;

	if (!strncmp(msg, "BYE ", 4)) {
		if (!caller->ended) {
			caller->ended = switch_time_now();
			switch_copy_string(caller->bye, msg, sizeof(caller->bye));
		}
		send_response(caller->sock, msg, &peer, "200 OK", "", "");
	} else if (!strncmp(msg, "SIP/2.0 200 ", 12)) {
		if (!caller->answered) caller->answered = switch_time_now();
		copy_header(msg, "From:", from, sizeof(from));
		copy_header(msg, "To:", to, sizeof(to));
		copy_header(msg, "Call-ID:", call_id, sizeof(call_id));
		switch_snprintf(ack, sizeof(ack),
						"ACK sip:%s@" PROFILE_ADDR " SIP/2.0\r\nVia: SIP/2.0/UDP 127.0.0.1:%d;branch=z9hG4bK-ack-%" SWITCH_TIME_T_FMT "\r\n%s%s%s"
						"CSeq: 1 ACK\r\nMax-Forwards: 70\r\nContent-Length: 0\r\n\r\n", number, CALLER_PORT, switch_time_now(), from, to, call_id);
		send_to_profile(caller->sock, ack);
	}
}

/*
 * Calls the number, whose dialplan calls the two destinations. A destination that answers hangs up 2 seconds later.
 * Ends when the caller gets a BYE, or after 15 seconds.
 */
static switch_bool_t call_two_destinations(const char *number, destination_t dest[2], caller_t *caller)
{
	static const char *sdp = "v=0\r\no=caller 1 1 IN IP4 127.0.0.1\r\ns=-\r\nc=IN IP4 127.0.0.1\r\nt=0 0\r\nm=audio 53072 RTP/AVP 0\r\na=rtpmap:0 PCMU/8000\r\n";
	static int count = 0;
	switch_time_t end = switch_time_now() + 15000000;
	switch_bool_t ready;
	char msg[2048];
	int i;

	dest[0].port = PEER_PORT;
	dest[1].port = SECOND_PORT;
	dest[0].sock = udp_socket(dest[0].port, 1);
	dest[1].sock = udp_socket(dest[1].port, 1);
	caller->sock = udp_socket(CALLER_PORT, 1);
	ready = dest[0].sock >= 0 && dest[1].sock >= 0 && caller->sock >= 0;

	count++;
	if (ready) {
		switch_snprintf(msg, sizeof(msg),
						"INVITE sip:%s@" PROFILE_ADDR " SIP/2.0\r\nVia: SIP/2.0/UDP 127.0.0.1:%d;branch=z9hG4bK-invite-%d\r\n"
						"From: <sip:caller@127.0.0.1>;tag=caller-%d\r\nTo: <sip:%s@127.0.0.1>\r\nCall-ID: two-destinations-%d@127.0.0.1\r\nCSeq: 1 INVITE\r\n"
						"Contact: <sip:caller@127.0.0.1:%d>\r\nMax-Forwards: 70\r\nContent-Type: application/sdp\r\nContent-Length: %d\r\n\r\n%s",
						number, CALLER_PORT, count, count, number, count, CALLER_PORT, (int) strlen(sdp), sdp);
		send_to_profile(caller->sock, msg);
	}

	while (ready && !caller->ended && switch_time_now() < end) {
		struct pollfd fds[3] = { { dest[0].sock, POLLIN }, { dest[1].sock, POLLIN }, { caller->sock, POLLIN } };

		if (poll(fds, 3, 50) > 0) {
			if (fds[0].revents) destination_receive(&dest[0]);
			if (fds[1].revents) destination_receive(&dest[1]);
			if (fds[2].revents) caller_receive(caller, number);
		}

		for (i = 0; i < 2; i++) {
			switch_time_t now = switch_time_now();

			if (dest[i].answer_after_msec && dest[i].invited && !dest[i].answered && !dest[i].cancelled &&
				now > dest[i].invited + (switch_time_t) dest[i].answer_after_msec * 1000) {
				destination_answer(&dest[i]);
			}
			if (dest[i].answered && !dest[i].hung_up && now > dest[i].answered + 2000000) {
				destination_hang_up(&dest[i]);
			}
		}
	}

	/* Time for the last answers */
	switch_yield(500000);
	for (i = 0; i < 2; i++) {
		if (dest[i].sock >= 0) close(dest[i].sock);
	}
	if (caller->sock >= 0) close(caller->sock);

	return ready;
}

static void send_options(char *answer, size_t size)
{
	static int count = 0;
	struct sockaddr_in from = { 0 };
	char msg[1024];
	int sock = udp_socket(PEER_PORT, 5);

	*answer = '\0';
	if (sock < 0) return;

	count++;
	switch_snprintf(msg, sizeof(msg),
					"OPTIONS sip:test@127.0.0.1:%d SIP/2.0\r\nVia: SIP/2.0/UDP 127.0.0.1:%d;branch=z9hG4bK-options-%d\r\n"
					"From: <sip:peer@127.0.0.1>;tag=o%d\r\nTo: <sip:test@127.0.0.1>\r\nCall-ID: options-%d@127.0.0.1\r\n"
					"CSeq: 1 OPTIONS\r\nMax-Forwards: 70\r\nContent-Length: 0\r\n\r\n", PROFILE_PORT, PEER_PORT, count, count, count);
	send_to_profile(sock, msg);
	receive_message(sock, answer, size, &from);
	close(sock);
}

static switch_core_session_t *call(const char *dial_string)
{
	switch_core_session_t *session = NULL;
	switch_call_cause_t cause = SWITCH_CAUSE_NONE;

	switch_ivr_originate(NULL, &session, &cause, dial_string, 10, NULL, NULL, NULL, NULL, NULL, SOF_NONE, NULL, NULL);

	return session;
}

static void hang_up(switch_core_session_t *session)
{
	switch_channel_hangup(switch_core_session_get_channel(session), SWITCH_CAUSE_NORMAL_CLEARING);
	switch_core_session_rwunlock(session);
	switch_yield(1000000);
}

/* FreeSWITCH sends this event for each direction of a leg when its encryption is active. */
static int secure_events = 0;

static void on_call_secure(switch_event_t *event)
{
	secure_events++;
}

/* Counts the frames with the 1000 Hz tone, which repeats every 8 samples. Sound that is not decrypted does not. */
static int frames_with_tone(switch_core_session_t *session, int msec)
{
	switch_time_t end = switch_time_now() + (switch_time_t) msec * 1000;
	int found = 0;

	while (switch_time_now() < end) {
		switch_frame_t *frame = NULL;
		uint8_t *data;
		uint32_t i, same = 0, loud = 0;

		if (switch_core_session_read_frame(session, &frame, SWITCH_IO_FLAG_NONE, 0) != SWITCH_STATUS_SUCCESS) break;
		if (!frame || switch_test_flag(frame, SFF_CNG) || frame->datalen != 160) continue;

		data = (uint8_t *) frame->data;
		for (i = 8; i < frame->datalen; i++) {
			if (data[i] == data[i - 8]) same++;
			if ((data[i] & 0x7f) < 0x60) loud++;
		}

		if (same >= 137 && loud) found++;
	}

	return found;
}

/* Finds the leg that FreeSWITCH answered itself. The caller must unlock it. */
static switch_core_session_t *other_leg(switch_core_session_t *session)
{
	switch_console_callback_match_t *all = switch_core_session_findall();
	switch_console_callback_match_node_t *node;
	switch_core_session_t *found = NULL;

	for (node = all ? all->head : NULL; node && !found; node = node->next) {
		if (strcmp(node->val, switch_core_session_get_uuid(session))) {
			found = switch_core_session_locate(node->val);
		}
	}

	if (all) switch_console_free_matches(&all);

	return found;
}

FST_CORE_EX_BEGIN("./conf-karoo-calls", SCF_VG | SCF_USE_SQL)
{
FST_MODULE_BEGIN(mod_sofia, karoo_calls)
{
	FST_SETUP_BEGIN()
	{
		switch_yield(2000000);
	}
	FST_SETUP_END()

	FST_TEARDOWN_BEGIN()
	{
	}
	FST_TEARDOWN_END()

	FST_TEST_BEGIN(secure_call_has_audio)
	{
		switch_core_session_t *session;
		switch_core_session_t *answered;
		switch_channel_t *channel;
		const char *sdp, *crypto;

		secure_events = 0;
		switch_event_bind("test_karoo_calls", SWITCH_EVENT_CALL_SECURE, SWITCH_EVENT_SUBCLASS_ANY, on_call_secure, NULL);
		session = call("{ignore_early_media=true,rtp_secure_media=mandatory:" SUITE "}sofia/internal/tone@" PROFILE_ADDR);
		fst_requires(session);
		channel = switch_core_session_get_channel(session);

		sdp = switch_channel_get_variable(channel, SWITCH_R_SDP_VARIABLE);
		fst_requires(sdp);
		fst_check_string_has(sdp, "RTP/SAVP ");
		crypto = strstr(sdp, "a=crypto:");
		fst_requires(crypto);
		fst_xcheck(strstr(crypto, SUITE " inline:") != NULL, "The answer must have the offered suite");
		fst_xcheck(strstr(crypto + 1, "a=crypto:") == NULL, "The answer must have one crypto line");

		fst_xcheck(frames_with_tone(session, 3000) > 50, "The caller must hear the tone");
		fst_xcheck(secure_events == 4, "Encryption must be active in both directions on both legs");

		fst_check_string_equals(switch_str_nil(switch_channel_get_variable(channel, "rtp_secure_media_negotiated")), SUITE);
		fst_xcheck(switch_channel_ready(channel), "The caller must still be connected");

		answered = other_leg(session);
		fst_requires(answered);
		fst_check_string_equals(switch_str_nil(switch_channel_get_variable(switch_core_session_get_channel(answered), "rtp_secure_media_negotiated")), SUITE);
		fst_xcheck(switch_channel_up(switch_core_session_get_channel(answered)), "The answered leg must still be connected");
		switch_core_session_rwunlock(answered);

		hang_up(session);
		switch_event_unbind_callback(on_call_secure);
	}
	FST_TEST_END()

	FST_TEST_BEGIN(login_after_407)
	{
		peer_t peer = { 0 };
		switch_thread_t *thread = NULL;
		switch_threadattr_t *attr = NULL;
		switch_status_t status;
		switch_core_session_t *session;
		int i;

		peer.sock = udp_socket(PEER_PORT, 12);
		fst_requires(peer.sock >= 0);
		switch_threadattr_create(&attr, fst_pool);
		switch_threadattr_stacksize_set(attr, SWITCH_THREAD_STACKSIZE);
		fst_requires(switch_thread_create(&thread, attr, peer_run, &peer, fst_pool) == SWITCH_STATUS_SUCCESS);

		session = call("{sip_auth_username=" AUTH_USER ",sip_auth_password=" AUTH_PASSWORD "}sofia/internal/peer@" PEER_ADDR);
		fst_xcheck(session != NULL, "The call must be answered after the login");
		if (session) {
			switch_yield(500000);
			hang_up(session);
		}
		switch_thread_join(&status, thread);
		close(peer.sock);

		fst_check_int_equals(peer.logins, 2);
		fst_xcheck(peer.got_ack, "The 200 must get an ACK");
		for (i = 0; i < 2; i++) {
			fst_check_string_equals(peer.login[i].qop, "auth");
			fst_check_string_equals(peer.login[i].nonce, i ? "nonce-2" : "nonce-1");
			fst_check_string_equals(peer.login[i].nc, "00000001");
			fst_xcheck(!zstr_buf(peer.login[i].cnonce), "The login must have a cnonce");
			fst_check_string_equals(peer.login[i].response, peer.login[i].expected);
		}
		fst_check_string_not_equals(peer.login[0].cnonce, peer.login[1].cnonce);
	}
	FST_TEST_END()

	FST_TEST_BEGIN(options_at_session_limit)
	{
		char answer[4096];
		uint32_t limit = switch_core_session_limit(0);
		switch_core_session_t *session;

		send_options(answer, sizeof(answer));
		fst_check_string_starts_with(answer, "SIP/2.0 200 ");

		session = call("{ignore_early_media=true}sofia/internal/tone@" PROFILE_ADDR);
		fst_requires(session);
		switch_core_session_limit(1);
		send_options(answer, sizeof(answer));
		switch_core_session_limit(limit);
		fst_check_string_starts_with(answer, "SIP/2.0 503 ");
		fst_check_string_has(answer, "Retry-After: 300");

		send_options(answer, sizeof(answer));
		fst_check_string_starts_with(answer, "SIP/2.0 200 ");
		hang_up(session);
	}
	FST_TEST_END()

	FST_TEST_BEGIN(hold_and_resume)
	{
		hold_peer_t peer = { 0 };
		switch_thread_t *thread = NULL;
		switch_threadattr_t *attr = NULL;
		switch_status_t status;
		switch_core_session_t *session;

		peer.sock = udp_socket(PEER_PORT, 12);
		fst_requires(peer.sock >= 0);
		switch_threadattr_create(&attr, fst_pool);
		switch_threadattr_stacksize_set(attr, SWITCH_THREAD_STACKSIZE);
		fst_requires(switch_thread_create(&thread, attr, hold_peer_run, &peer, fst_pool) == SWITCH_STATUS_SUCCESS);

		session = call("sofia/internal/peer@" PEER_ADDR);
		fst_xcheck(session != NULL, "The call must be answered");
		if (session) {
			/* The same steps as the Karoo command uuid_toggle_hold */
			switch_channel_set_variable(switch_core_session_get_channel(session), "session_locally_held", "true");
			fst_check(switch_ivr_hold(session, NULL, SWITCH_FALSE) == SWITCH_STATUS_SUCCESS);
			switch_yield(1000000);
			fst_check(switch_ivr_unhold(session) == SWITCH_STATUS_SUCCESS);
			switch_yield(1000000);
			hang_up(session);
		}
		switch_thread_join(&status, thread);
		close(peer.sock);

		fst_check_int_equals(peer.offers, 3);
		fst_check_string_has(peer.offer[1], "a=sendonly");
		fst_check_string_has(peer.offer[2], "m=audio ");
		fst_check_string_does_not_have(peer.offer[2], "m=audio 0 ");
		fst_check_string_does_not_have(peer.offer[2], "a=sendonly");
		fst_check_string_does_not_have(peer.offer[2], "a=recvonly");
		fst_check_string_does_not_have(peer.offer[2], "a=inactive");
	}
	FST_TEST_END()

	FST_TEST_BEGIN(both_at_once_first_answers)
	{
		destination_t dest[2] = { { 500, NULL, "Q.850;cause=16;text=\"callee-hang-up\"" }, { 0 } };
		caller_t caller = { 0 };

		fst_requires(call_two_destinations("both", dest, &caller));
		fst_xcheck(dest[0].invited && dest[1].invited, "Both destinations must be called");
		fst_xcheck(dest[1].cancelled > dest[0].answered && dest[1].cancelled < dest[0].hung_up, "The second destination must get a CANCEL while the first is in the call");
		fst_xcheck(!dest[0].cancelled, "The answered destination must not get a CANCEL");
		fst_xcheck(caller.answered != 0, "The caller must be answered");
		fst_xcheck(dest[0].got_ack, "The 200 must get an ACK");
		fst_xcheck(dest[0].hung_up && caller.ended > dest[0].hung_up, "The call must last until the answered destination hangs up");
		fst_requires(!zstr_buf(caller.bye));
		fst_check_string_has(caller.bye, "callee-hang-up");
		/* Karoo chooses the route from this header. The value of the leg must win over the value of the caller's channel. */
		fst_check_string_has(dest[0].invite, "X-TMC-dest: softphone");
		fst_check_string_does_not_have(dest[0].invite, "ir_alt_uri");
		fst_check_string_has(dest[1].invite, "X-TMC-dest: ir_alt_uri");
		fst_check_string_does_not_have(dest[1].invite, "softphone");
	}
	FST_TEST_END()

	FST_TEST_BEGIN(both_at_once_second_answers)
	{
		destination_t dest[2] = { { 0 }, { 500 } };
		caller_t caller = { 0 };

		fst_requires(call_two_destinations("both", dest, &caller));
		fst_xcheck(dest[0].invited && dest[1].invited, "Both destinations must be called");
		fst_xcheck(dest[0].cancelled > dest[1].answered && dest[0].cancelled < dest[1].hung_up, "The first destination must get a CANCEL while the second is in the call");
		fst_xcheck(!dest[1].cancelled, "The answered destination must not get a CANCEL");
		fst_xcheck(caller.answered != 0, "The caller must be answered");
		fst_xcheck(dest[1].got_ack, "The 200 must get an ACK");
		fst_xcheck(dest[1].hung_up && caller.ended > dest[1].hung_up, "The call must last until the answered destination hangs up");
	}
	FST_TEST_END()

	FST_TEST_BEGIN(second_is_called_after_the_time_limit)
	{
		destination_t dest[2] = { { 0 }, { 3000 } };
		caller_t caller = { 0 };

		fst_requires(call_two_destinations("sequence", dest, &caller));
		fst_requires(dest[0].invited);
		/* call_timeout is 2 seconds. FreeSWITCH counts whole seconds, so it ends after 1 to 2 seconds. */
		fst_xcheck(dest[0].cancelled >= dest[0].invited + 900000 && dest[0].cancelled <= dest[0].invited + 4000000, "The first destination must get a CANCEL at the time limit");
		fst_xcheck(dest[1].invited >= dest[0].cancelled - 100000, "The second destination must be called after the time limit, not before");
		fst_xcheck(caller.answered != 0, "The caller must be answered");
		fst_xcheck(dest[1].got_ack, "The 200 must get an ACK");
		fst_xcheck(dest[1].hung_up && caller.ended > dest[1].hung_up, "The call must last until the answered destination hangs up");
		fst_check_string_has(dest[0].invite, "X-TMC-dest: softphone");
		fst_check_string_has(dest[1].invite, "X-TMC-dest: ir_alt_uri");
	}
	FST_TEST_END()

	FST_TEST_BEGIN(reason_of_the_refused_leg_is_not_in_the_bye)
	{
		destination_t dest[2] = { { 0, "Q.850;cause=17;text=\"first-leg\"" }, { 500 } };
		caller_t caller = { 0 };

		fst_requires(call_two_destinations("sequence", dest, &caller));
		fst_xcheck(dest[1].invited > dest[0].invited && dest[1].invited < dest[0].invited + 900000, "The second destination must be called because of the 486, before the time limit");
		fst_xcheck(caller.answered != 0, "The caller must be answered");
		fst_xcheck(dest[1].got_ack, "The 200 must get an ACK");
		fst_xcheck(dest[1].hung_up && caller.ended > dest[1].hung_up, "The call must last until the answered destination hangs up");
		fst_requires(!zstr_buf(caller.bye));
		fst_check_string_does_not_have(caller.bye, "first-leg");
	}
	FST_TEST_END()

	FST_TEST_BEGIN(first_answers_and_second_is_not_called)
	{
		destination_t dest[2] = { { 500 }, { 0 } };
		caller_t caller = { 0 };

		fst_requires(call_two_destinations("sequence", dest, &caller));
		fst_xcheck(dest[0].answered && !dest[0].cancelled, "The first destination must be in the call");
		fst_xcheck(caller.answered != 0, "The caller must be answered");
		fst_xcheck(dest[0].got_ack, "The 200 must get an ACK");
		fst_xcheck(dest[0].hung_up && caller.ended > dest[0].hung_up, "The call must last until the answered destination hangs up");
		fst_xcheck(!dest[1].invited, "The second destination must not be called");
	}
	FST_TEST_END()
}
FST_MODULE_END()
}
FST_CORE_END()
