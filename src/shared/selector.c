/**
 * selector.c - un muliplexor de entrada salida
 */
#include <assert.h> // :)
#include <errno.h>  // :)
#include <limits.h>
#include <pthread.h>
#include <signal.h>
#include <stdio.h>  // perror
#include <stdlib.h> // malloc
#include <string.h> // memset

#include "selector.h"
#include <fcntl.h>
#include <stdint.h> // SIZE_MAX
#include <sys/epoll.h>
#include <sys/socket.h>
#include <sys/types.h>
#include <unistd.h>

#define N(x) (sizeof(x) / sizeof((x)[0]))

#define ERROR_DEFAULT_MSG "something failed"

/** retorna una descripción humana del fallo */
const char *selector_error(const selector_status status) {
  const char *msg;
  switch (status) {
  case SELECTOR_SUCCESS:
    msg = "Success";
    break;
  case SELECTOR_ENOMEM:
    msg = "Not enough memory";
    break;
  case SELECTOR_MAXFD:
    msg = "Can't handle any more file descriptors";
    break;
  case SELECTOR_IARGS:
    msg = "Illegal argument";
    break;
  case SELECTOR_IO:
    msg = "I/O error";
    break;
  default:
    msg = ERROR_DEFAULT_MSG;
  }
  return msg;
}

static void wake_handler(const int signal) {
  // nada que hacer. está solo para interrumpir el epoll_pwait
}

// señal a usar para las notificaciones de resolución
struct selector_init conf;
static sigset_t emptyset, blockset;

selector_status selector_init(const struct selector_init *c) {
  memcpy(&conf, c, sizeof(conf));

  // Inicializamos el sistema de comunicación entre threads y el selector
  // principal. La técnica, adaptada para su uso con epoll_pwait, se encuentra
  // descripta en "The new pselect() system call"
  // <https://lwn.net/Articles/176911/> March 24, 2006
  selector_status ret = SELECTOR_SUCCESS;
  struct sigaction act = {
    .sa_handler = wake_handler,
  };

  // 0. calculamos mascara para evitar que se interrumpa antes de llegar al
  //    select
  sigemptyset(&blockset);
  sigaddset(&blockset, conf.signal);
  if (-1 == sigprocmask(SIG_BLOCK, &blockset, NULL)) {
    ret = SELECTOR_IO;
    goto finally;
  }

  // 1. Registramos una función que atenderá la señal de interrupción
  //    del selector.
  //    Esta interrupción es útil en entornos multi-hilos.
  if (sigaction(conf.signal, &act, 0)) {
    ret = SELECTOR_IO;
    goto finally;
  }
  sigemptyset(&emptyset);

finally:
  return ret;
}

selector_status selector_close() {
  // Nada para liberar.
  // TODO(juan): podriamos reestablecer el handler de la señal.
  return SELECTOR_SUCCESS;
}

// estructuras internas
struct item {
  int fd;
  fd_interest interest;
  bool in_epoll;
  const fd_handler *handler;
  void *data;
};

/* tarea bloqueante */
struct blocking_job {
  /** selector dueño de la resolucion */
  fd_selector s;
  /** file descriptor dueño de la resolucion */
  int fd;

  /** datos del trabajo provisto por el usuario */
  void *data;

  /** el siguiente en la lista */
  struct blocking_job *next;
};

/** marca para usar en item->fd para saber que no está en uso */
static const int FD_UNUSED = -1;

/** verifica si el item está usado */
#define ITEM_USED(i) ((FD_UNUSED != (i)->fd))

struct fdselector {
  // almacenamos en una jump table donde la entrada es el file descriptor.
  // Asumimos que el espacio de file descriptors no va a ser esparso; pero
  // esto podría mejorarse utilizando otra estructura de datos
  struct item *fds;
  size_t fd_size; // cantidad de elementos posibles de fds
  /** cantidad de descriptors registrados actualmente */
  size_t fd_count;

  /** epoll fd que concentra los eventos registrados */
  int epfd;
  /** buffer para epoll_pwait(), dimensionado a la cantidad registrada */
  struct epoll_event *events;
  size_t events_size;

  /** fd maximo registrado (se mantiene por compatibilidad interna) */
  int max_fd; // max(.fds[].fd)

  /** timeout prototipico para usar en epoll_pwait() */
  struct timespec master_t;

  // notificaciónes entre blocking jobs y el selector
  volatile pthread_t selector_thread;
  /** protege el acceso a resolutions jobs */
  pthread_mutex_t resolution_mutex;
  /**
   * lista de trabajos blockeantes que finalizaron y que pueden ser
   * notificados.
   */
  struct blocking_job *resolution_jobs;
};

/**
 * cantidad máxima de file descriptors que podemos indexar con un int.
 * El límite real lo impone RLIMIT_NOFILE del proceso.
 */
#define ITEMS_MAX_SIZE ((size_t) INT_MAX)

/**
 * determina el tamaño a crecer, generando algo de slack para no tener
 * que realocar constantemente.
 */
static size_t next_capacity(const size_t n) {
  unsigned bits = 0;
  size_t tmp = n;
  while (tmp != 0) {
    tmp >>= 1;
    bits++;
  }
  tmp = 1UL << bits;

  assert(tmp >= n);
  if (tmp > ITEMS_MAX_SIZE) { tmp = ITEMS_MAX_SIZE; }

  return tmp + 1;
}

static inline void item_init(struct item *item) {
  item->fd = FD_UNUSED;
  item->in_epoll = false;
}

/**
 * inicializa los nuevos items. `last' es el indice anterior.
 * asume que ya está blanqueada la memoria.
 */
static void items_init(fd_selector s, const size_t last) {
  assert(last <= s->fd_size);
  for (size_t i = last; i < s->fd_size; i++) { item_init(s->fds + i); }
}

/**
 * calcula el fd maximo registrado, decreciendo desde el maximo conocido
 */
static int items_max_fd(fd_selector s) {
  int max = s->max_fd;
  while (max > 0 && !ITEM_USED(s->fds + max)) { max--; }
  return max;
}

static uint32_t interest_to_epoll(fd_interest interest) {
  uint32_t events = 0;
  if (interest & OP_READ) { events |= EPOLLIN; }
  if (interest & OP_WRITE) { events |= EPOLLOUT; }
  return events;
}

static selector_status
item_update_epoll(fd_selector s, struct item *item) {
  const uint32_t events = interest_to_epoll(item->interest);

  // Los fds en OP_NOOP no deben quedar registrados en epoll: epoll reporta
  // EPOLLHUP/EPOLLERR aunque la máscara de eventos sea cero, lo que haría
  // girar selector_select sin despachar nada. select() tampoco los incluía
  // en sus fd_sets, así que removemos el fd hasta que vuelva a tener interés.
  if (events == 0) {
    if (item->in_epoll) {
      if (
        -1 == epoll_ctl(s->epfd, EPOLL_CTL_DEL, item->fd, NULL) &&
        errno != ENOENT && errno != EBADF
      ) {
        return SELECTOR_IO;
      }
      item->in_epoll = false;
    }
    return SELECTOR_SUCCESS;
  }

  struct epoll_event ev = {
    .events = events,
    .data.fd = item->fd,
  };
  const int op = item->in_epoll ? EPOLL_CTL_MOD : EPOLL_CTL_ADD;
  if (-1 == epoll_ctl(s->epfd, op, item->fd, &ev)) { return SELECTOR_IO; }
  item->in_epoll = true;
  return SELECTOR_SUCCESS;
}

/**
 * garantizar cierta cantidad de elemenos en `fds'.
 * Se asegura de que `n' sea un número que la plataforma donde corremos lo
 * soporta
 */
static selector_status ensure_capacity(fd_selector s, const size_t n) {
  selector_status ret = SELECTOR_SUCCESS;

  const size_t element_size = sizeof(*s->fds);
  if (n < s->fd_size) {
    // nada para hacer, entra...
    ret = SELECTOR_SUCCESS;
  } else if (n > ITEMS_MAX_SIZE) {
    // me estás pidiendo más de lo que se puede.
    ret = SELECTOR_MAXFD;
  } else if (NULL == s->fds) {
    // primera vez.. alocamos
    const size_t new_size = next_capacity(n);
    if (new_size > SIZE_MAX / element_size) {
      ret = SELECTOR_ENOMEM;
      goto finally;
    }

    struct item *fds = calloc(new_size, element_size);
    if (NULL == fds) {
      ret = SELECTOR_ENOMEM;
      goto finally;
    }

    s->fds = fds;
    s->fd_size = new_size;
    items_init(s, 0);
  } else {
    // hay que agrandar...
    const size_t new_size = next_capacity(n);
    if (new_size > SIZE_MAX / element_size) { // ver MEM07-C
      ret = SELECTOR_ENOMEM;
    } else {
      struct item *tmp = realloc(s->fds, new_size * element_size);
      if (NULL == tmp) {
        ret = SELECTOR_ENOMEM;
      } else {
        s->fds = tmp;
        const size_t old_size = s->fd_size;
        s->fd_size = new_size;

        items_init(s, old_size);
      }
    }
  }

finally:
  return ret;
}

fd_selector selector_new(const size_t initial_elements) {
  size_t size = sizeof(struct fdselector);
  fd_selector ret = malloc(size);
  if (ret != NULL) {
    memset(ret, 0x00, size);
    ret->epfd = -1;
    ret->master_t.tv_sec = conf.select_timeout.tv_sec;
    ret->master_t.tv_nsec = conf.select_timeout.tv_nsec;
    assert(ret->max_fd == 0);
    ret->resolution_jobs = 0;
    pthread_mutex_init(&ret->resolution_mutex, 0);
    ret->epfd = epoll_create1(EPOLL_CLOEXEC);
    if (ret->epfd == -1 || 0 != ensure_capacity(ret, initial_elements)) {
      selector_destroy(ret);
      ret = NULL;
    }
  }
  return ret;
}

void selector_destroy(fd_selector s) {
  // lean ya que se llama desde los casos fallidos de _new.
  if (s != NULL) {
    if (s->fds != NULL) {
      for (size_t i = 0; i < s->fd_size; i++) {
        if (ITEM_USED(s->fds + i)) { selector_unregister_fd(s, i); }
      }
    }
    pthread_mutex_destroy(&s->resolution_mutex);
    struct blocking_job *j = s->resolution_jobs;
    while (j != NULL) {
      struct blocking_job *aux = j;
      j = j->next;
      free(aux);
    }
    free(s->events);
    free(s->fds);
    if (s->epfd >= 0) { close(s->epfd); }
    free(s);
  }
}

#define INVALID_FD(fd) ((fd) < 0 || ((size_t) (fd)) > ITEMS_MAX_SIZE)

selector_status selector_register(
  fd_selector s,
  const int fd,
  const fd_handler *handler,
  const fd_interest interest,
  void *data
) {
  selector_status ret = SELECTOR_SUCCESS;
  // 0. validación de argumentos
  if (s == NULL || INVALID_FD(fd) || handler == NULL) {
    ret = SELECTOR_IARGS;
    goto finally;
  }
  // 1. tenemos espacio?
  size_t ufd = (size_t) fd;
  if (ufd >= s->fd_size) {
    ret = ensure_capacity(s, ufd);
    if (SELECTOR_SUCCESS != ret) { goto finally; }
  }

  // 2. registración
  struct item *item = s->fds + ufd;
  if (ITEM_USED(item)) {
    ret = SELECTOR_FDINUSE;
    goto finally;
  } else {
    item->fd = fd;
    item->handler = handler;
    item->interest = interest;
    item->in_epoll = false;
    item->data = data;

    if (SELECTOR_SUCCESS != item_update_epoll(s, item)) {
      memset(item, 0x00, sizeof(*item));
      item_init(item);
      ret = SELECTOR_IO;
      goto finally;
    }

    // actualizo colaterales
    s->fd_count++;
    if (fd > s->max_fd) { s->max_fd = fd; }
  }

finally:
  return ret;
}

selector_status selector_unregister_fd(fd_selector s, const int fd) {
  selector_status ret = SELECTOR_SUCCESS;

  if (NULL == s || INVALID_FD(fd)) {
    ret = SELECTOR_IARGS;
    goto finally;
  }

  struct item *item = s->fds + fd;
  if (!ITEM_USED(item)) {
    ret = SELECTOR_IARGS;
    goto finally;
  }

  // Quitar del epoll antes de handle_close: el callback puede cerrar el fd.
  if (
    item->in_epoll &&
    -1 == epoll_ctl(s->epfd, EPOLL_CTL_DEL, fd, NULL) && errno != ENOENT &&
    errno != EBADF
  ) {
    ret = SELECTOR_IO;
    goto finally;
  }

  if (item->handler->handle_close != NULL) {
    struct selector_key key = {
      .s = s,
      .fd = item->fd,
      .data = item->data,
    };
    item->handler->handle_close(&key);
  }

  item->interest = OP_NOOP;

  memset(item, 0x00, sizeof(*item));
  item_init(item);
  s->fd_count--;
  s->max_fd = items_max_fd(s);

finally:
  return ret;
}

selector_status selector_set_interest(fd_selector s, int fd, fd_interest i) {
  selector_status ret = SELECTOR_SUCCESS;

  if (NULL == s || INVALID_FD(fd)) {
    ret = SELECTOR_IARGS;
    goto finally;
  }
  struct item *item = s->fds + fd;
  if (!ITEM_USED(item)) {
    ret = SELECTOR_IARGS;
    goto finally;
  }
  const fd_interest previous = item->interest;
  item->interest = i;
  ret = item_update_epoll(s, item);
  if (ret != SELECTOR_SUCCESS) { item->interest = previous; }
finally:
  return ret;
}

selector_status
selector_set_interest_key(struct selector_key *key, fd_interest i) {
  selector_status ret;

  if (NULL == key || NULL == key->s || INVALID_FD(key->fd)) {
    ret = SELECTOR_IARGS;
  } else {
    ret = selector_set_interest(key->s, key->fd, i);
  }

  return ret;
}

selector_status selector_append_interest(fd_selector s, int fd, fd_interest i) {
  selector_status ret = SELECTOR_SUCCESS;

  if (NULL == s || INVALID_FD(fd)) {
    ret = SELECTOR_IARGS;
    goto finally;
  }
  struct item *item = s->fds + fd;
  if (!ITEM_USED(item)) {
    ret = SELECTOR_IARGS;
    goto finally;
  }
  const fd_interest previous = item->interest;
  item->interest |= i;
  ret = item_update_epoll(s, item);
  if (ret != SELECTOR_SUCCESS) { item->interest = previous; }
finally:
  return ret;
}

selector_status selector_clear_interest(fd_selector s, int fd, fd_interest i) {
  selector_status ret = SELECTOR_SUCCESS;

  if (NULL == s || INVALID_FD(fd)) {
    ret = SELECTOR_IARGS;
    goto finally;
  }
  struct item *item = s->fds + fd;
  if (!ITEM_USED(item)) {
    ret = SELECTOR_IARGS;
    goto finally;
  }
  const fd_interest previous = item->interest;
  item->interest &= ~i;
  ret = item_update_epoll(s, item);
  if (ret != SELECTOR_SUCCESS) { item->interest = previous; }
finally:
  return ret;
}

/**
 * se encarga de manejar los resultados de epoll_pwait().
 * se encuentra separado para facilitar el testing
 */
static void
handle_events(fd_selector s, const struct epoll_event *events, int n) {
  struct selector_key key = {
    .s = s,
  };
  const uint32_t read_events = EPOLLIN | EPOLLHUP | EPOLLERR;
  const uint32_t write_events = EPOLLOUT | EPOLLHUP | EPOLLERR;

  for (int i = 0; i < n; i++) {
    const int fd = events[i].data.fd;
    if (fd < 0 || (size_t) fd >= s->fd_size) { continue; }
    struct item *item = s->fds + fd;
    if (!ITEM_USED(item)) { continue; }

    const uint32_t revents = events[i].events;
    key.fd = fd;
    key.data = item->data;
    if ((revents & read_events) && (OP_READ & item->interest)) {
      if (item->handler->handle_read == 0) {
        assert(("OP_READ arrived but no handler. bug!" == 0));
      } else {
        item->handler->handle_read(&key);
      }
    }

    // handle_read puede haber cerrado el fd o registrado nuevos fds, lo que
    // puede reallocar s->fds. Volver a buscar el item antes de usarlo.
    item = s->fds + fd;
    if (!ITEM_USED(item)) { continue; }
    key.data = item->data;

    if ((revents & write_events) && (OP_WRITE & item->interest)) {
      if (item->handler->handle_write == 0) {
        assert(("OP_WRITE arrived but no handler. bug!" == 0));
      } else {
        item->handler->handle_write(&key);
      }
    }
  }
}


static void handle_block_notifications(fd_selector s) {
  struct selector_key key = {
    .s = s,
  };
  pthread_mutex_lock(&s->resolution_mutex);
  struct blocking_job *j = s->resolution_jobs;
  while (j != NULL) {

    struct item *item = s->fds + j->fd;
    // The fd may have been closed and reused since the job was queued, or
    // belong to a handler without block support.
    if (ITEM_USED(item) && item->handler->handle_block != NULL) {
      key.fd = item->fd;
      key.data = item->data;
      item->handler->handle_block(&key);
    }

    struct blocking_job *aux = j;
    j = j->next;
    free(aux);
  }
  s->resolution_jobs = 0;
  pthread_mutex_unlock(&s->resolution_mutex);
}

selector_status selector_notify_block(fd_selector s, const int fd) {
  selector_status ret = SELECTOR_SUCCESS;

  // TODO(juan): usar un pool
  struct blocking_job *job = malloc(sizeof(*job));
  if (job == NULL) {
    ret = SELECTOR_ENOMEM;
    goto finally;
  }
  job->s = s;
  job->fd = fd;

  // encolamos en el selector los resultados
  pthread_mutex_lock(&s->resolution_mutex);
  job->next = s->resolution_jobs;
  s->resolution_jobs = job;
  pthread_mutex_unlock(&s->resolution_mutex);

  // notificamos al hilo principal
  pthread_kill(s->selector_thread, conf.signal);

finally:
  return ret;
}

selector_status selector_wake(fd_selector s) {
  if (s == NULL) return SELECTOR_IARGS;
  pthread_kill(s->selector_thread, conf.signal);
  return SELECTOR_SUCCESS;
}

static selector_status ensure_events_capacity(fd_selector s, size_t n) {
  if (n < 1) { n = 1; }
  if (n <= s->events_size) { return SELECTOR_SUCCESS; }
  if (n > (size_t) INT_MAX) { return SELECTOR_MAXFD; }

  size_t new_size = s->events_size == 0 ? 16 : s->events_size;
  while (new_size < n) {
    if (new_size > (size_t) INT_MAX / 2) {
      new_size = (size_t) INT_MAX;
      break;
    }
    new_size *= 2;
  }
  if (new_size > SIZE_MAX / sizeof(*s->events)) { return SELECTOR_ENOMEM; }

  struct epoll_event *events = realloc(s->events, new_size * sizeof(*events));
  if (NULL == events) { return SELECTOR_ENOMEM; }
  s->events = events;
  s->events_size = new_size;
  return SELECTOR_SUCCESS;
}

static selector_status timeout_ms(const struct timespec *ts, int *out) {
  if (ts->tv_sec < 0 || ts->tv_nsec < 0 || ts->tv_nsec >= 1000000000L) {
    return SELECTOR_IO;
  }
  if (ts->tv_sec > INT_MAX / 1000) {
    *out = INT_MAX;
    return SELECTOR_SUCCESS;
  }
  long long ms = (long long) ts->tv_sec * 1000;
  ms += (ts->tv_nsec + 999999L) / 1000000L;
  *out = ms > INT_MAX ? INT_MAX : (int) ms;
  return SELECTOR_SUCCESS;
}

selector_status selector_select(fd_selector s) {
  selector_status ret = SELECTOR_SUCCESS;
  s->selector_thread = pthread_self();

  int timeout;
  ret = timeout_ms(&s->master_t, &timeout);
  if (ret != SELECTOR_SUCCESS) { goto finally; }

  ret = ensure_events_capacity(s, s->fd_count);
  if (ret != SELECTOR_SUCCESS) { goto finally; }

  int fds =
    epoll_pwait(s->epfd, s->events, (int) s->events_size, timeout, &emptyset);
  if (-1 == fds) {
    switch (errno) {
    case EAGAIN:
    case EINTR:
      // si una señal nos interrumpio. ok!
      break;
    default:
      ret = SELECTOR_IO;
      goto finally;
    }
  } else if (fds > 0) {
    handle_events(s, s->events, fds);
  }
  if (ret == SELECTOR_SUCCESS) { handle_block_notifications(s); }
finally:
  return ret;
}

int selector_fd_set_nio(const int fd) {
  int ret = 0;
  int flags = fcntl(fd, F_GETFL, 0);
  if (flags == -1) {
    ret = -1;
  } else {
    if (fcntl(fd, F_SETFL, flags | O_NONBLOCK) == -1) { ret = -1; }
  }
  return ret;
}
