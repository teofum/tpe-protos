#ifndef UI_HEADER
#define UI_HEADER

#include <stdbool.h>

#include <shared/types.h>

typedef struct vec2i {
  i16 x, y;
} vec2i;

typedef struct rect {
  i16 x, y, w, h;
} rect;

typedef struct ui_textbuf {
  char *buf;
  usize len, cap, cur;
} ui_textbuf;

typedef struct ui_tabindex {
  u16 idx, n_items;
} ui_tabindex;

void ui_init();
void ui_shutdown();

void ui_update_input();
i32 ui_char();

void ui_begin();
void ui_end();

void ui_textbuf_init(ui_textbuf *buf, usize cap);

ui_tabindex ui_tabindex_create(u16 n_items);
void ui_tabindex_update(ui_tabindex *ti);
void ui_tabindex_next(ui_tabindex *ti);
void ui_tabindex_prev(ui_tabindex *ti);
bool ui_tabitem(ui_tabindex *ti, u16 idx);

bool ui_textinput(rect r, const char *label, ui_textbuf *buf, bool active);

#endif
