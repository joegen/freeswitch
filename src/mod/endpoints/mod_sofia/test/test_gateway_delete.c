/*
 * Tests for deleting gateways of a profile.
 *
 * The gateways have register=true, so a deleted gateway stays in the list of the profile
 * for two checks of the profile worker. Run this test with valgrind to see if the worker
 * uses a gateway after its memory is freed.
 */

#include <switch.h>
#include <test/switch_test.h>

static int readd_deleted = 0;
static int glob_one_deleted = 0;
static int other_deleted = 0;

static void on_gateway_delete(switch_event_t *event)
{
	const char *name = switch_event_get_header(event, "Gateway");

	if (zstr(name)) return;

	if (!strcmp(name, "readd")) {
		readd_deleted++;
	} else if (!strcmp(name, "glob-one")) {
		glob_one_deleted++;
	} else if (!strcmp(name, "other")) {
		other_deleted++;
	}
}

static switch_bool_t sofia_cmd(const char *args, const char *expected)
{
	switch_stream_handle_t stream = { 0 };
	switch_bool_t found;

	SWITCH_STANDARD_STREAM(stream);
	switch_api_execute("sofia", args, NULL, &stream);
	printf("sofia %s: %s\n", args, (char *) stream.data);
	found = strstr((char *) stream.data, expected) ? SWITCH_TRUE : SWITCH_FALSE;
	switch_safe_free(stream.data);

	return found;
}

FST_CORE_EX_BEGIN("./conf-gateways", SCF_VG | SCF_USE_SQL)
{
FST_MODULE_BEGIN(mod_sofia, gateway_delete)
{
	FST_SETUP_BEGIN()
	{
		switch_event_bind("test_gateway_delete", SWITCH_EVENT_CUSTOM, "sofia::gateway_delete", on_gateway_delete, NULL);
		switch_yield(5000000);
	}
	FST_SETUP_END()

	FST_TEARDOWN_BEGIN()
	{
		switch_event_unbind_callback(on_gateway_delete);
	}
	FST_TEARDOWN_END()

	FST_TEST_BEGIN(delete_and_add_again)
	{
		int i;

		readd_deleted = 0;

		for (i = 0; i < 3; i++) {
			fst_check(sofia_cmd("profile internal killgw readd", "+OK"));
			fst_check(sofia_cmd("profile internal rescan", "+OK"));
			switch_yield(6000000);
		}

		fst_xcheck(readd_deleted == 3, "Each deleted gateway must leave the profile once");
		fst_xcheck(sofia_cmd("status gateway readd", "sip:readd@"), "The new gateway must be there");
	}
	FST_TEST_END()

	FST_TEST_BEGIN(killgw_glob_deletes_only_matches)
	{
		glob_one_deleted = other_deleted = 0;

		fst_check(sofia_cmd("profile internal killgw_glob glob-*", "+OK"));
		switch_yield(6000000);

		fst_xcheck(glob_one_deleted == 1, "The gateway that matches must be deleted");
		fst_xcheck(other_deleted == 0, "A gateway that does not match must stay");
		fst_xcheck(sofia_cmd("status gateway other", "sip:other@"), "A gateway that does not match must stay");
	}
	FST_TEST_END()
}
FST_MODULE_END()
}
FST_CORE_END()
