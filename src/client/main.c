#include <assert.h>
#include <stdio.h>
#include <stdlib.h>

#include <client/client.h>
#include <client/ui.h>
#include <shared/admin_types.h>
#include <shared/auth.h>
#include <shared/mem.h>
#include <shared/types.h>

int main(int argc, char *const *argv) {
  ui_init();

  ui_textbuf uname;
  ui_textbuf_init(&uname, AUTH_MAX_CREDENTIAL_LENGTH);
  ui_textbuf passwd;
  ui_textbuf_init(&passwd, AUTH_MAX_CREDENTIAL_LENGTH);

  ui_tabindex ti = ui_tabindex_create(2);

  while (true) {
    ui_update_input();
    ui_begin();

    ui_anchor_next(UI_CENTER, UI_CENTER);
    ui_origin_next(UI_CENTER, UI_CENTER);
    ui_window((rect){0, 0, 50, 11}, "Login");
    {
      ui_tabindex_update(&ti);

      rect r = {0, 0, 0};
      if (ui_textinput(r, "Username", &uname, ui_tabitem(&ti, 0)))
        ui_tabindex_next(&ti);

      r.y += 4;
      ui_maskedinput(r, "Password", &passwd, ui_tabitem(&ti, 1));
    }
    ui_frame_end();

    ui_end();
    usleep(20000);
  }

  ui_shutdown();

  // client *cli = cl_init();

  //   bool valid_user = false, valid_pass = false;
  //   char *input = NULL;
  //   usize in_cap = 0;
  //   isize in_len = 0;
  //
  //   while (!valid_user) {
  //     printf("user: ");
  //     in_len = getline(&input, &in_cap, stdin);
  //     assert(in_len != -1);
  //     input[in_len - 1] = 0; // Remove newline
  //     valid_user = auth_credential_is_valid(input);
  //   }
  //   char *uname = safe_strdup(input);
  //
  //   while (!valid_pass) {
  //     printf("password: ");
  //     in_len = getline(&input, &in_cap, stdin);
  //     assert(in_len != -1);
  //     input[in_len - 1] = 0; // Remove newline
  //     valid_pass = auth_credential_is_valid(input);
  //   }
  //   char *passwd = safe_strdup(input);
  //
  //   free(input);

  // admin_status res = cl_connect(cli, uname, passwd);
  // switch (res) {
  // case AR_SUCCESS:
  //   printf("Authenticated as %s\n", uname);
  //   printf("Your role is %s\n", auth_role_name(cl_get_role(cli)));
  //   break;
  // case AR_SERVFAIL:
  //   printf("Auth failed: general server failure\n");
  //   break;
  // case AR_INVALID_LOGIN:
  //   printf("Auth failed: bad credentials\n");
  //   break;
  // case AR_UNAUTHORIZED:
  //   printf("Auth failed: permission denied\n");
  //   break;
  // case AR_UNAVAILABLE:
  //   printf("Auth failed: method unavailable (unreachable)\n");
  //   assert(false);
  // case AR_BAD_REQUEST:
  //   printf("Auth failed: bad request\n");
  //   break;
  // }
  //   cl_disconnect(cli);
  //
  //   cl_shutdown(cli);

  return 0;
}
