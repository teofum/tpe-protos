#ifndef UI_HEADER
#define UI_HEADER

#include <stdbool.h>

#include <shared/types.h>

/* -- Color ----------------------------------------------------------------- */

#define BLACK 0
#define RED 1
#define GREEN 2
#define YELLOW 3
#define BLUE 4
#define MAGENTA 5
#define CYAN 6
#define WHITE 7

#define BRIGHT(c) ((c) + 8)

#define RGB(r, g, b) ((r) * 36 + (g) * 6 + (b) + 16)

#define GREY(i) ((i) + 232)

#define BG(c) ((c) << 8)
#define PAIR(fg, bg) (BG(bg) | (fg))

/* -- Semantic color -------------------------------------------------------- */

#define COLOR_DEFAULT GREY(20)
#define COLOR_DIM GREY(14)
#define COLOR_HIGHLIGHT RGB(2, 4, 3)

#define COLOR_WIN_BORDER GREY(10)
#define COLOR_WIN_TITLE WHITE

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

typedef struct ui_numbuf {
  i64 val;
  i64 min, max, step;
} ui_numbuf;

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
bool ui_take_char(i32 key); // If input is key return true and consume it
void ui_disabled(bool disabled);
void ui_end_disabled();

void ui_textbuf_init(ui_textbuf *buf, usize cap);
void ui_textbuf_clear(ui_textbuf *buf);
void ui_numbuf_init(ui_numbuf *buf, i64 min, i64 max, i64 step);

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

void ui_color(u32 color_pair);
void ui_color_next(u32 color_pair);

/* -- UI Drawing Primitives ------------------------------------------------- */

void ui_hline(i16 x0, i16 y0, i16 w);
void ui_vline(i16 x0, i16 y0, i16 h);
void ui_rect(rect r);

/* -- UI Widgets ------------------------------------------------------------ */

void ui_frame_begin(rect r, ui_frame_style style, vec2i padding);
void ui_frame_end();
void ui_window(rect r, const char *title, vec2i padding);

void ui_text(rect r, const char *fmt, ...);
void ui_text_a(rect r, i32 attr, const char *fmt, ...);
u16 ui_text_wrap(rect r, const char *fmt, ...);

bool ui_button(rect r, const char *label, bool active);

bool ui_checkbox(rect r, const char *label, bool *checked, bool active);

bool ui_textinput(rect r, const char *label, ui_textbuf *buf, bool active);
bool ui_maskedinput(rect r, const char *label, ui_textbuf *buf, bool active);

bool ui_numinput(rect r, const char *label, ui_numbuf *buf, bool active);

void ui_histogram(
  rect r,
  usize data_len,
  void *data,
  u32 (*getter)(void *, usize, u16)
);

void ui_progress(rect r, u64 val, u64 max);

void ui_spinner(rect r);

#endif
