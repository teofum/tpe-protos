#include <assert.h>
#include <ctype.h>
#include <curses.h>
#include <limits.h>
#include <locale.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <wchar.h>

#include <shared/mem.h>
#include <shared/time_utils.h>
#include <shared/types.h>
#include <shared/utils.h>

#include "ui.h"

#define HLINE L"─"
#define VLINE L"│"
#define R_ULCORNER L"╭"
#define R_URCORNER L"╮"
#define R_LLCORNER L"╰"
#define R_LRCORNER L"╯"
#define ARROW_LEFT L"◂"
#define ARROW_RIGHT L"▸"
#define BRAILLE(dots) ((wchar_t[]){_braille((dots)), 0})

typedef struct ui_frame ui_frame;
struct ui_frame {
  rect bounds;
  ui_frame *container;
};

static i32 _char = ERR;
static ui_frame *_frame = NULL;
static bool _disabled = false;

static ui_align _hanchor = UI_START;
static ui_align _vanchor = UI_START;
static ui_align _hanchor_t = UI_START;
static ui_align _vanchor_t = UI_START;

static ui_align _horigin = UI_START;
static ui_align _vorigin = UI_START;
static ui_align _horigin_t = UI_START;
static ui_align _vorigin_t = UI_START;

static u32 _color = COLOR_DEFAULT;
static u32 _color_t = COLOR_DEFAULT;

/* -- Internal drawing helpers ---------------------------------------------- */

/**
 * For dot-matrix drawing with braille characters.
 * Shifts bits so `dots` maps cleanly to individual dots (2x4): from LSB,
 * - Bits 0-3 map to the left column, top to bottom
 * - Bits 4-7 map to the right column, top to bottom
 */
static wchar_t _braille(u8 dots) {
  return 0x2800u | ((dots) & 0x07u) | (((dots) & 0x08u) << 3) |
         (((dots) & 0x70u) >> 1) | ((dots) & 0x80u);
}

static rect _align(
  rect r,
  ui_align hanchor,
  ui_align vanchor,
  ui_align horigin,
  ui_align vorigin
) {
  rect c = _frame != NULL ? _frame->bounds : ui_screen_bounds();

  r.x += c.x;
  if (hanchor != UI_START) r.x += hanchor == UI_CENTER ? c.w / 2 : c.w;
  r.y += c.y;
  if (vanchor != UI_START) r.y += vanchor == UI_CENTER ? c.h / 2 : c.h;

  if (r.w <= 0) r.w += horigin == UI_END ? (r.x - c.x) + 1 : c.w - (r.x - c.x);
  if (r.h <= 0) r.h += vorigin == UI_END ? (r.y - c.y) + 1 : c.h - (r.y - c.y);

  if (horigin != UI_START) r.x -= horigin == UI_CENTER ? r.w / 2 : r.w - 1;
  if (vorigin != UI_START) r.y -= vorigin == UI_CENTER ? r.h / 2 : r.h - 1;

  return r;
}

static rect _align_default(rect r) {
  r = _align(r, _hanchor_t, _vanchor_t, _horigin_t, _vorigin_t);
  _hanchor_t = _hanchor;
  _vanchor_t = _vanchor;
  _horigin_t = _horigin;
  _vorigin_t = _vorigin;
  return r;
}

static void _clear_rect(rect r) {
  for (int y = r.y; y < r.y + r.h; y++)
    for (int x = r.x; x < r.x + r.w; x++) mvaddch(y, x, ' ');
}

static void _hline(i16 y, i16 x, i16 w) {
  move(y, x);
  for_range(_, x, x + w) addwstr(HLINE);
}

static void _vline(i16 y0, i16 x, i16 h) {
  for_range(y, y0, y0 + h) mvaddwstr(y, x, VLINE);
}

static void _rect(rect r) {
  u16 x2 = r.x + r.w - 1;
  u16 y2 = r.y + r.h - 1;

  _hline(r.y, r.x, r.w);
  _hline(y2, r.x, r.w);
  _vline(r.y, r.x, r.h);
  _vline(r.y, x2, r.h);
  mvaddwstr(r.y, r.x, R_ULCORNER);
  mvaddwstr(y2, r.x, R_LLCORNER);
  mvaddwstr(r.y, x2, R_URCORNER);
  mvaddwstr(y2, x2, R_LRCORNER);
}

static u32 _default_color() {
  u32 c = _color_t;
  _color_t = _color;
  return c;
}

/* -- UI module lifecycle --------------------------------------------------- */

void ui_init() {
  setlocale(LC_ALL, ""); // Enable UTF-8
  (void) initscr();
  (void) nonl();
  cbreak();
  nodelay(stdscr, true); // Nonblocking input
  keypad(stdscr, true);  // Enable non-char keys
  curs_set(false);       // Hide terminal cursor
  noecho();              // Disable echo

  static i16 rgb_lv[] = {0, 370, 530, 680, 840, 1000};
  static i16 grey_lv[] = {30,  70,  100, 140, 180, 220, 260, 300,
                          340, 370, 400, 460, 500, 540, 580, 620,
                          660, 700, 740, 780, 820, 850, 890, 930};

  if (has_colors()) {
    start_color();

    // Initialize RGB and grayscale colors
    if (can_change_color()) {
      for (i32 r = 0; r < 6; r++) {
        for (i32 g = 0; g < 6; g++) {
          for (i32 b = 0; b < 6; b++) {
            init_color(RGB(r, g, b), rgb_lv[r], rgb_lv[g], rgb_lv[b]);
          }
        }
      }

      for (i32 i = 0; i < 24; i++) {
        init_color(GREY(i), grey_lv[i], grey_lv[i], grey_lv[i]);
      }
    }

    for (i32 fg = 0; fg < 256; fg++) {
      for (i32 bg = 0; bg < 256; bg++) {
        init_extended_pair(fg + (bg << 8), fg, bg);
      }
    }
  }
}

void ui_shutdown() {
  curs_set(true);
  endwin();
}

void ui_begin() {
  erase();
}

void ui_end() {
  refresh();
}

/* -- Input ----------------------------------------------------------------- */

void ui_update_input() {
  _char = getch();
}

i32 ui_char() {
  return _char;
}

bool ui_take_char(i32 key) {
  if (_char != key) return false;
  _char = ERR;
  return true;
}

void ui_disabled(bool disabled) {
  _disabled = disabled;
}

void ui_end_disabled() {
  _disabled = false;
}

/* -- Helpers --------------------------------------------------------------- */

void ui_textbuf_init(ui_textbuf *buf, usize cap) {
  buf->buf = safe_calloc(1, cap + 1);
  buf->cap = cap;
  buf->len = 0;
  buf->cur = 0;
}

void ui_textbuf_clear(ui_textbuf *buf) {
  if (!buf || !buf->buf) return;
  buf->buf[0] = '\0';
  buf->len = 0;
  buf->cur = 0;
}

void ui_numbuf_init(ui_numbuf *buf, i64 min, i64 max, i64 step) {
  assert(min <= max);
  *buf = (ui_numbuf){
    .min = min,
    .max = max,
    .step = step,
    .val = max(min(0, max), min),
  };
}

ui_tabindex ui_tabindex_create(u16 n_items) {
  ui_tabindex ti = {.idx = 0, .n_items = n_items};
  return ti;
}

void ui_tabindex_update(ui_tabindex *ti) {
  if (ui_take_char('\t')) {
    ui_tabindex_next(ti);
  } else if (ui_take_char(KEY_BTAB)) {
    ui_tabindex_prev(ti);
  }
}

void ui_tabindex_next(ui_tabindex *ti) {
  ti->idx = (ti->idx == ti->n_items - 1) ? 0 : ti->idx + 1;
}

void ui_tabindex_prev(ui_tabindex *ti) {
  ti->idx = (ti->idx == 0) ? ti->n_items - 1 : ti->idx - 1;
}

bool ui_tabitem(ui_tabindex *ti, u16 idx) {
  return ti->idx == idx;
}

rect ui_screen_bounds() {
  return (rect){.x = 0, .y = 0, .w = COLS, .h = LINES};
}

void ui_anchor(ui_align halign, ui_align valign) {
  _hanchor_t = _hanchor = halign;
  _vanchor_t = _vanchor = valign;
}

void ui_anchor_next(ui_align halign, ui_align valign) {
  _hanchor_t = halign;
  _vanchor_t = valign;
}

void ui_origin(ui_align halign, ui_align valign) {
  _horigin_t = _horigin = halign;
  _vorigin_t = _vorigin = valign;
}

void ui_origin_next(ui_align halign, ui_align valign) {
  _horigin_t = halign;
  _vorigin_t = valign;
}

vec2i ui_avail(vec2i v) {
  rect c = _frame != NULL ? _frame->bounds : ui_screen_bounds();

  if (_hanchor_t != UI_START) v.x += _hanchor_t == UI_CENTER ? c.w / 2 : c.w;
  if (_vanchor_t != UI_START) v.y += _vanchor_t == UI_CENTER ? c.h / 2 : c.h;

  v.x = _horigin_t == UI_END ? v.x + 1 : c.w - v.x;
  v.y = _vorigin_t == UI_END ? v.y + 1 : c.h - v.y;

  return v;
}

void ui_color(u32 color_pair) {
  _color = _color_t = color_pair;
}

void ui_color_next(u32 color_pair) {
  _color_t = color_pair;
}

/* -- UI Drawing Primitives ------------------------------------------------- */

void ui_hline(i16 x0, i16 y0, i16 w) {
  rect r = _align_default((rect){x0, y0, w, 1});
  attr_set(A_NORMAL, _default_color(), NULL);
  _hline(r.y, r.x, r.w);
}

void ui_vline(i16 x0, i16 y0, i16 h) {
  rect r = _align_default((rect){x0, y0, 1, h});
  attr_set(A_NORMAL, _default_color(), NULL);
  _vline(r.y, r.x, r.h);
}

void ui_rect(rect r) {
  attr_set(A_NORMAL, _default_color(), NULL);
  _rect(_align_default(r));
}

/* -- Frames ---------------------------------------------------------------- */

void ui_frame_begin(rect r, ui_frame_style style, vec2i padding) {
  rect frect = _align_default(r);

  if (style != UI_FRAME_NONE) {
    attr_set(A_NORMAL, COLOR_WIN_BORDER, NULL);
    _clear_rect(frect);
  }

  if (style == UI_FRAME_BORDER) {
    _rect(frect);

    padding.x += 1;
    padding.y += 1;
  }

  frect.x += padding.x;
  frect.w -= padding.x * 2;
  frect.y += padding.y;
  frect.h -= padding.y * 2;

  ui_frame *new_frame = new(ui_frame);
  *new_frame = (ui_frame){.bounds = frect, .container = _frame};
  _frame = new_frame;
}

void ui_frame_end() {
  assert(_frame != NULL);
  ui_frame *container = _frame->container;
  free(_frame);
  _frame = container;
}

void ui_window(rect r, const char *title, vec2i padding) {
  ui_frame_begin(r, UI_FRAME_BORDER, padding);

  ui_anchor_next(UI_START, UI_START);
  rect titlebar =
    _align_default((rect){1 - padding.x, -1 - padding.y, r.w + 6, 1});

  if (title) {
    mvaddstr(titlebar.y, titlebar.x, "┐");
    mvaddstr(titlebar.y, titlebar.x + 1 + strlen(title), "┌");

    attr_set(A_BOLD, COLOR_WIN_TITLE, NULL);
    move(titlebar.y, titlebar.x + 1);
    printw("%s", title);
  }
}

/* -- Text ------------------------------------------------------------------ */

u16 _vtext(rect r, bool wrap, i32 attr, const char *fmt, va_list args) {
  char *str = NULL;
  i32 len = vasprintf(&str, fmt, args);
  assert(len != -1);
  if (!len) {
    free(str);
    return 0;
  }

  if (r.w == 0 && !wrap) r.w = len;
  r = _align_default(r);
  attr_set(attr, _default_color(), NULL);

  u16 lines = 0;
  if (wrap) {
    if (r.w <= 0 || r.h <= 0) {
      free(str);
      return 0;
    }

    const char *p = str;
    const char *end = str + len;
    usize width = (usize) r.w;
    while (p < end && lines < (u16) r.h) {
      while (p < end && isspace((unsigned char) *p)) p++;
      if (p >= end) break;

      usize remaining = (usize) (end - p);
      usize line_len;
      usize advance;

      if (remaining <= width) {
        line_len = remaining;
        advance = remaining;
      } else if (isspace((unsigned char) p[width])) {
        line_len = width;
        advance = width;
      } else {
        usize break_len = 0;
        for (usize i = width; i > 0; i--) {
          if (isspace((unsigned char) p[i - 1])) {
            break_len = i - 1;
            break;
          }
        }
        if (break_len > 0) {
          line_len = break_len;
          advance = break_len;
        } else {
          line_len = width;
          advance = width;
        }
      }

      mvaddnstr(r.y + lines, r.x, p, line_len);
      lines++;
      p += advance;
    }
  } else {
    if (len > r.w && r.w > 0) {
      if (r.w >= 3) {
        memcpy(str + r.w - 3, "...", 3);
        str[r.w] = '\0';
      } else {
        memset(str, '.', (usize) r.w);
        str[r.w] = '\0';
      }
    }
    mvaddnstr(r.y, r.x, str, len);
    lines = 1;
  }

  free(str);
  return lines;
}

void ui_text(rect r, const char *fmt, ...) {
  va_list args;
  va_start(args, fmt);
  _vtext(r, false, A_NORMAL, fmt, args);
  va_end(args);
}

void ui_text_a(rect r, i32 attr, const char *fmt, ...) {
  va_list args;
  va_start(args, fmt);
  _vtext(r, false, attr, fmt, args);
  va_end(args);
}

u16 ui_text_wrap(rect r, const char *fmt, ...) {
  va_list args;
  va_start(args, fmt);
  u16 lines = _vtext(r, true, A_NORMAL, fmt, args);
  va_end(args);
  return lines;
}

/* -- Button ---------------------------------------------------------------- */

bool ui_button(rect r, const char *label, bool active) {
  r.h = 1;
  r = _align_default(r);

  const bool disabled = _disabled;
  const u32 active_color = disabled ? COLOR_DIM : COLOR_HIGHLIGHT;
  i32 pair = active ? BG(active_color) : COLOR_DIM;
  attr_set(A_NORMAL, 0, &pair);
  if (active) {
    _clear_rect(r);
  } else {
    mvaddch(r.y, r.x, '[');
    mvaddch(r.y, r.x + r.w - 1, ']');
  }

  pair = active ? BG(active_color) : (disabled ? COLOR_DIM : COLOR_DEFAULT);
  attr_set(A_NORMAL, 0, &pair);
  r.x += 2;
  r.w -= 4;
  usize len = strlen(label);
  if (len < r.w) r.x += (r.w - len) / 2;
  mvaddnstr(r.y, r.x, label, r.w);

  if (
    active && !disabled &&
    (ui_take_char('\n') || ui_take_char('\r') || ui_take_char(' '))
  )
    return true;

  return false;
}

/* -- Checkbox -------------------------------------------------------------- */

bool ui_checkbox(rect r, const char *label, bool *checked, bool active) {
  r.h = 1;
  r = _align_default(r);

  i32 pair = active ? COLOR_HIGHLIGHT : COLOR_DIM;
  attr_set(A_NORMAL, 0, &pair);
  mvaddch(r.y, r.x, '[');
  mvaddch(r.y, r.x + 2, ']');

  if (checked && *checked) {
    i32 pair = active ? COLOR_HIGHLIGHT : COLOR_WIN_TITLE;
    attr_set(A_BOLD, 0, &pair);
    mvaddstr(r.y, r.x + 1, "✔");
  }

  pair = active ? COLOR_HIGHLIGHT : COLOR_DEFAULT;
  attr_set(A_NORMAL, 0, &pair);
  r.x += 3;
  mvaddnstr(r.y, r.x, label, r.w);

  if (
    active && (ui_take_char('\n') || ui_take_char('\r') || ui_take_char(' '))
  ) {
    if (checked) *checked = !(*checked);
    return true;
  }

  return false;
}

/* -- Text Input ------------------------------------------------------------ */

static bool _ui_textinput_impl(
  rect r,
  const char *label,
  ui_textbuf *buf,
  bool active,
  char mask
) {
  r.h = 3;
  r = _align_default(r);

  bool ret = false;

  attr_set(A_NORMAL, active ? COLOR_HIGHLIGHT : COLOR_DIM, NULL);
  _rect(r);

  if (label) {
    move(r.y, r.x);
    printw("%s ", label);
  }

  attr_set(A_NORMAL, COLOR_DEFAULT, NULL);
  move(r.y + 1, r.x + 1);
  if (mask) {
    for (u32 i = 0; i < buf->len; i++) addch(mask);
  } else {
    printw("%s", buf->buf);
  }

  if (active) {
    if (ui_take_char('\n') || ui_take_char('\r')) {
      ret = true;
    } else if (ui_take_char(KEY_LEFT)) {
      if (buf->cur > 0) buf->cur--;
    } else if (ui_take_char(KEY_RIGHT)) {
      if (buf->cur < buf->len) buf->cur++;
    } else if (ui_take_char(KEY_BACKSPACE)) {
      if (buf->cur > 0) {
        char *at_cur = buf->buf + buf->cur;
        usize len = buf->len - buf->cur + 1;
        memmove(at_cur - 1, at_cur, len);
        buf->cur--;
        buf->len--;
      }
    } else if (
      _char >= 0 && _char <= UCHAR_MAX && isprint((unsigned char) _char)
    ) {
      i32 key = _char;
      if (ui_take_char(key) && buf->len < buf->cap) {
        if (buf->cur < buf->len) {
          char *at_cur = buf->buf + buf->cur;
          usize len = buf->len - buf->cur;
          memmove(at_cur + 1, at_cur, len);
        }
        buf->buf[buf->cur++] = (char) key;
        buf->buf[++buf->len] = 0;
      }
    }

    i32 pair = BG(COLOR_DEFAULT);
    attr_set(A_NORMAL, 0, &pair);
    char cur_char = buf->buf[buf->cur];
    mvaddch(r.y + 1, r.x + 1 + buf->cur, cur_char == 0 ? ' ' : cur_char);
  }

  return ret;
}

bool ui_textinput(rect r, const char *label, ui_textbuf *buf, bool active) {
  return _ui_textinput_impl(r, label, buf, active, 0);
}

bool ui_maskedinput(rect r, const char *label, ui_textbuf *buf, bool active) {
  return _ui_textinput_impl(r, label, buf, active, '*');
}


/* -- Numeric Input --------------------------------------------------------- */

bool ui_numinput(rect r, const char *label, ui_numbuf *buf, bool active) {
  r.h = 3;
  r = _align_default(r);

  bool ret = false;
  i32 border_pair = active ? COLOR_HIGHLIGHT : COLOR_DIM;

  attr_set(A_NORMAL, border_pair, NULL);
  _rect(r);

  if (label) {
    move(r.y, r.x);
    printw("%s ", label);
  }

  char value[32];
  i32 len = snprintf(value, sizeof value, "%ld", buf->val);
  if (len > r.w - 2) len = r.w - 2;

  attr_set(A_NORMAL, COLOR_DEFAULT, NULL);
  move(r.y + 1, r.x + 1 + max(0, (r.w - 2 - len) / 2));
  printw("%s", value);

  if (active) {
    attr_set(A_NORMAL, border_pair, NULL);
    mvaddwstr(r.y + 1, r.x + 1, ARROW_LEFT);
    mvaddwstr(r.y + 1, r.x + r.w - 2, ARROW_RIGHT);

    if (ui_take_char('-') || ui_take_char(KEY_LEFT)) {
      i64 next = buf->val - buf->step;
      if (buf->val >= next && next >= buf->min) buf->val = next;
    } else if (ui_take_char('+') || ui_take_char(KEY_RIGHT)) {
      i64 next = buf->val + buf->step;
      if (buf->val <= next && next <= buf->max) buf->val = next;
    }
  }

  return ret;
}

/* -- Histogram ------------------------------------------------------------- */

static void _hist_col_b(i16 y0, i16 h, i16 x, u32 lval, u32 rval) {
  for_range(j, 0, h) {
    i16 y = y0 - j;
    u32 ldots = (1 << (min(lval - min(lval, 4 * j), 4))) - 1;
    u32 rdots = (1 << (min(rval - min(rval, 4 * j), 4))) - 1;
    u8 dots = ldots << 4 | rdots;
    dots = reverse_bits_u8(dots);
    u32 r = min(j * 2, h) * 5 / h;
    u32 g = min(h * 2 - j * 2, h) * 5 / h;
    attr_set(A_BOLD, RGB(max(0, min(r, 5)), max(0, min(g, 5)), 2), NULL);
    mvaddwstr(y, x, BRAILLE(dots));
  }
}

static void _hist_col_t(i16 y0, i16 h, i16 x, u32 lval, u32 rval) {
  for_range(j, 0, h) {
    i16 y = y0 + j;
    u32 ldots = (1 << (min(lval - min(lval, 4 * j), 4))) - 1;
    u32 rdots = (1 << (min(rval - min(rval, 4 * j), 4))) - 1;
    u8 dots = rdots << 4 | ldots;
    u32 r = min(j * 2, h) * 5 / h;
    u32 g = min(h * 2 - j * 2, h) * 5 / h;
    attr_set(A_BOLD, RGB(max(0, min(r, 5)), max(0, min(g, 5)), 2), NULL);
    mvaddwstr(y, x, BRAILLE(dots));
  }
}

void ui_histogram(
  rect r,
  usize data_len,
  void *data,
  u32 (*getter)(void *, usize, u16)
) {
  bool top_aligned = _vorigin_t == UI_START;
  bool left_aligned = _horigin_t == UI_START;
  r = _align_default(r);

  void (*col_fn)(i16, i16, i16, u32, u32) =
    top_aligned ? _hist_col_t : _hist_col_b;

  i16 x0 = left_aligned ? r.x : r.x + r.w - 1;
  i16 y0 = top_aligned ? r.y : r.y + r.h - 1;
  i16 h = r.h;
  u32 rval = 0;

  data_len = min(data_len, r.w * 2);
  for_range(i, 0, data_len) {
    u32 x = left_aligned ? x0 + i / 2 : x0 - i / 2;
    if (i % 2) {
      col_fn(y0, h, x, getter(data, i, h * 4), rval);
    } else {
      rval = getter(data, i, h * 4);
      if (i == data_len - 1) col_fn(y0, h, x, 0, rval);
    }
  }
}

/* -- Progress bar ---------------------------------------------------------- */

void ui_progress(rect r, u64 val, u64 max) {
  static const char *blocks[] = {" ", "▏", "▎", "▍", "▌", "▋", "▊", "▉", "█"};

  r.h = 1;
  r = _align_default(r);

  u64 vmax = r.w * 8;
  u64 vval = vmax * val / max;
  for_range(x, 0, r.w) {
    u64 lval = min(8, vval - min(vval, x * 8));
    u32 red = min(x * 2, r.w) * 5 / r.w;
    u32 grn = min(r.w * 2 - x * 2, r.w) * 5 / r.w;
    attr_set(A_BOLD, RGB(max(0, min(red, 5)), max(0, min(grn, 5)), 2), NULL);
    mvaddstr(r.y, r.x + x, blocks[lval]);
  }
}

static const u8 _spinner[] = {
  0b00000111,
  0b00010011,
  0b00110001,
  0b01110000,
  0b11100000,
  0b11001000,
  0b10001100,
  0b00001110,
};

void ui_spinner(rect r) {
  u64 t = timespec_to_ms(get_monotonic_time());
  t = (t / 100) % sizeof(_spinner);

  r.w = r.h = 1;
  r = _align_default(r);

  attr_set(A_BOLD, _default_color(), NULL);
  mvaddwstr(r.y, r.x, BRAILLE(_spinner[t]));
}
