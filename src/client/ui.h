#ifndef UI_HEADER
#define UI_HEADER

#include <stdbool.h>

#include <shared/types.h>

/* -- Types ----------------------------------------------------------------- */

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

typedef enum {
  UI_FRAME_NONE,
  UI_FRAME_BG,
  UI_FRAME_BORDER,
} ui_frame_style;

typedef enum {
  UI_START,
  UI_CENTER,
  UI_END,
} ui_align;

/* -- UI API ---------------------------------------------------------------- */

void ui_init();     // Initialize the TUI. Call once at program startup.
void ui_shutdown(); // Shut down the TUI. Call once at program shutdown.
void ui_begin();    // Start a frame. Call once per frame before any UI calls.
void ui_end();      // End a frame. Call once per frame after any UI calls.

void ui_update_input(); // Update input system, usually called after `ui_begin`.
i32 ui_char();

void ui_textbuf_init(ui_textbuf *buf, usize cap);

ui_tabindex ui_tabindex_create(u16 n_items);
void ui_tabindex_update(ui_tabindex *ti);
void ui_tabindex_next(ui_tabindex *ti);
void ui_tabindex_prev(ui_tabindex *ti);
bool ui_tabitem(ui_tabindex *ti, u16 idx);

rect ui_screen_bounds();

void ui_anchor(ui_align halign, ui_align valign);
void ui_anchor_next(ui_align halign, ui_align valign);
void ui_origin(ui_align halign, ui_align valign);
void ui_origin_next(ui_align halign, ui_align valign);

vec2i ui_avail(vec2i origin);

/* -- UI Drawing Primitives ------------------------------------------------- */

void ui_hline(i16 x0, i16 y0, i16 w);
void ui_vline(i16 x0, i16 y0, i16 h);
void ui_rect(rect r);

/* -- UI Widgets ------------------------------------------------------------ */

void ui_frame_begin(rect r, ui_frame_style style, vec2i padding);
void ui_frame_end();

void ui_window(rect r, const char *title);

void ui_text(rect r, const char *fmt, ...);
void ui_text_wrap(rect r, const char *fmt, ...);

bool ui_button(rect r, const char *label, bool active);

bool ui_textinput(rect r, const char *label, ui_textbuf *buf, bool active);
bool ui_maskedinput(rect r, const char *label, ui_textbuf *buf, bool active);

void ui_histogram(
  rect r,
  usize data_len,
  void *data,
  u32 (*getter)(void *, usize)
);

void ui_progress(rect r, u64 val, u64 max);

#endif
