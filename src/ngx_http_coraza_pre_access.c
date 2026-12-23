/*
 * Coraza connector for nginx
 *
 * You may not use this file except in compliance with
 * the License.  You may obtain a copy of the License at
 *
 *     http://www.apache.org/licenses/LICENSE-2.0
 *
 */

#ifndef CORAZA_DDEBUG
#define CORAZA_DDEBUG 0
#endif
#include "ddebug.h"

#include "ngx_http_coraza_common.h"

#define NGX_HTTP_CORAZA_REQUEST_BODY_FILE_CHUNK_SIZE (64 * 1024)

void
ngx_http_coraza_request_read(ngx_http_request_t *r)
{
    ngx_http_coraza_ctx_t *ctx;

    ctx = ngx_http_get_module_ctx(r, ngx_http_coraza_module);

#if defined(nginx_version) && nginx_version >= 8011
    r->main->count--;
#endif

    if (ctx->waiting_more_body)
    {
        ctx->waiting_more_body = 0;
        r->write_event_handler = ngx_http_core_run_phases;
        ngx_http_core_run_phases(r);
    }
}


/*
 * Reusable per-worker chunk buffer for ngx_http_coraza_append_request_body_file().
 * nginx workers are single-threaded and this function never yields to the
 * event loop between its use and its last read, so no two requests can be
 * inside this function at once and the buffer needs no locking.
 */
static u_char ngx_http_coraza_request_body_file_chunk[
    NGX_HTTP_CORAZA_REQUEST_BODY_FILE_CHUNK_SIZE];


#if (NGX_THREADS)
/*
 * coraza_thread_pool: submit and evaluate the request body in an nginx thread
 * pool, so the worker's event loop keeps serving other requests meanwhile.
 * The submission belongs in the task too: with SecRequestBodyLimitAction
 * ProcessPartial, the append that reaches SecRequestBodyLimit evaluates all of
 * phase 2 itself.
 *
 * The pool thread only calls the engine and reads the body, which nothing
 * modifies while the request is blocked.  Everything that changes nginx state
 * (pools, interventions, finalisation) stays on the worker.  As with
 * ngx_http_copy_filter's aio threads, r->main->blocked keeps nginx from
 * freeing the request while the task runs, and a timer on the task event
 * keeps a gracefully exiting worker (reload, quit) alive until the task has
 * completed.
 */
#define NGX_HTTP_CORAZA_THREAD_TIMEOUT  60000

typedef struct {
    coraza_transaction_t      tx;
    ngx_http_request_body_t  *body;    /* NULL: nothing to submit */
    u_char                   *chunk;   /* file read buffer, temp-file bodies */
    int                       pret;
} ngx_http_coraza_thread_ctx_t;


/* Runs in the pool thread: whether the transaction is already interrupted. */
static ngx_int_t
ngx_http_coraza_thread_interrupted(coraza_transaction_t tx)
{
    coraza_intervention_t *it;

    it = coraza_intervention(tx);
    if (it == NULL) {
        return 0;
    }

    coraza_free_intervention(it);
    return 1;
}


/*
 * Runs in the pool thread: submit an in-memory body.  Returns a
 * coraza_result_t: CORAZA_INTERRUPTION stops the submission early.
 */
static int
ngx_http_coraza_thread_append_bufs(ngx_http_coraza_thread_ctx_t *tc,
    ngx_log_t *log)
{
    ngx_chain_t  *cl;
    size_t        len;

    for (cl = tc->body->bufs; cl; cl = cl->next) {
        len = (size_t) (cl->buf->last - cl->buf->pos);

        if (len > INT_MAX) {
            ngx_log_error(NGX_LOG_ERR, log, 0,
                "coraza: request body chunk too large to inspect");
            return CORAZA_ERROR;
        }

        if (len > 0
            && coraza_append_request_body(tc->tx, cl->buf->pos,
                                          (int) len) != 0)
        {
            ngx_log_error(NGX_LOG_ERR, log, 0,
                "coraza: failed to append request body chunk for inspection");
            return CORAZA_ERROR;
        }

        if (ngx_http_coraza_thread_interrupted(tc->tx)) {
            return CORAZA_INTERRUPTION;
        }

        if (cl->buf->last_buf) {
            break;
        }
    }

    return CORAZA_OK;
}


/*
 * Runs in the pool thread: submit a file-buffered body, like
 * ngx_http_coraza_append_request_body_file() but without touching the
 * request, and with the task's own buffer instead of the per-worker one.
 */
static int
ngx_http_coraza_thread_append_file(ngx_http_coraza_thread_ctx_t *tc,
    ngx_log_t *log)
{
    ngx_file_t  file;
    off_t       body_size;
    off_t       offset;
    size_t      size;
    ssize_t     n;
    int         rc;

    body_size = tc->body->temp_file->file.offset;
    if (body_size == 0) {
        return CORAZA_OK;
    }

    if (body_size < 0) {
        ngx_log_error(NGX_LOG_ERR, log, 0,
            "coraza: invalid file-buffered request body size");
        return CORAZA_ERROR;
    }

    ngx_memzero(&file, sizeof(ngx_file_t));
    file.name = tc->body->temp_file->file.name;
    file.log = log;
    file.fd = ngx_open_file(file.name.data, NGX_FILE_RDONLY,
                            NGX_FILE_OPEN, 0);

    if (file.fd == NGX_INVALID_FILE) {
        ngx_log_error(NGX_LOG_ERR, log, ngx_errno,
            ngx_open_file_n " \"%V\" failed", &file.name);
        return CORAZA_ERROR;
    }

    rc = CORAZA_OK;

    for (offset = 0; offset < body_size; offset += n) {
        size = (size_t) ngx_min(body_size - offset,
            (off_t) NGX_HTTP_CORAZA_REQUEST_BODY_FILE_CHUNK_SIZE);

        n = ngx_read_file(&file, tc->chunk, size, offset);
        if (n == NGX_ERROR) {
            rc = CORAZA_ERROR;
            break;
        }

        if (n == 0) {
            ngx_log_error(NGX_LOG_ERR, log, 0,
                "coraza: file-buffered request body ended at %O of %O bytes",
                offset, body_size);
            rc = CORAZA_ERROR;
            break;
        }

        if (coraza_append_request_body(tc->tx, tc->chunk, (int) n) != 0) {
            ngx_log_error(NGX_LOG_ERR, log, 0,
                "coraza: failed to append file-buffered request body chunk "
                "for inspection");
            rc = CORAZA_ERROR;
            break;
        }

        if (ngx_http_coraza_thread_interrupted(tc->tx)) {
            rc = CORAZA_INTERRUPTION;
            break;
        }
    }

    if (ngx_close_file(file.fd) == NGX_FILE_ERROR) {
        ngx_log_error(NGX_LOG_ALERT, log, ngx_errno,
            ngx_close_file_n " \"%V\" failed", &file.name);
    }

    return rc;
}


/*
 * The task itself.  Logs only through the pool's log: the connection's log
 * handler reads request state that belongs to the worker.
 */
static void
ngx_http_coraza_thread_handler(void *data, ngx_log_t *log)
{
    ngx_http_coraza_thread_ctx_t *tc = data;

    if (tc->body != NULL) {
        tc->pret = tc->body->temp_file != NULL
                   ? ngx_http_coraza_thread_append_file(tc, log)
                   : ngx_http_coraza_thread_append_bufs(tc, log);

        if (tc->pret != CORAZA_OK) {
            return;
        }
    }

    tc->pret = coraza_process_request_body(tc->tx);
}


static void
ngx_http_coraza_thread_event_handler(ngx_event_t *ev)
{
    ngx_connection_t              *c;
    ngx_http_request_t            *r;
    ngx_http_coraza_ctx_t         *ctx;
    ngx_thread_task_t             *task;
    ngx_http_coraza_thread_ctx_t  *tc;
    ngx_uint_t                     terminated;

    r = ev->data;
    c = r->connection;

    if (ev->timedout) {
        /*
         * The task is still running.  Re-arm the timer instead of giving up:
         * the transaction is in use by the pool thread, and without a pending
         * timer a gracefully exiting worker would close the connection under
         * it.
         */
        ngx_log_error(NGX_LOG_WARN, c->log, 0,
                      "coraza: request body evaluation in the thread pool "
                      "takes longer than %d ms",
                      NGX_HTTP_CORAZA_THREAD_TIMEOUT);
        ev->timedout = 0;
        ngx_add_timer(ev, NGX_HTTP_CORAZA_THREAD_TIMEOUT);
        return;
    }

    if (ev->timer_set) {
        ngx_del_timer(ev);
    }

    task = (ngx_thread_task_t *) ((u_char *) ev
                                  - offsetof(ngx_thread_task_t, event));
    tc = task->ctx;

    ngx_http_set_log_request(c->log, r);

    r->main->blocked--;
    r->aio = 0;

    ctx = ngx_http_get_module_ctx(r, ngx_http_coraza_module);
    if (ctx != NULL) {
        ctx->phase2_pret = tc->pret;
        ctx->phase2_pending = 0;
        ctx->phase2_done = 1;
    }

    if (tc->chunk != NULL) {
        (void) ngx_pfree(r->pool, tc->chunk);
    }

    /*
     * If the main request was terminated meanwhile (e.g. the client went
     * away), a waiting subrequest must not run on: nginx has installed its
     * finalizer on the connection's active request only.  Before 1.25.4 nginx
     * has no such flag, and subrequests are never posted.
     */
#if (nginx_version >= 1025004)
    terminated = r->main->terminated;
#else
    terminated = 0;
#endif

    if (r->done || terminated) {
        c->write->handler(c->write);
    } else {
        r->write_event_handler(r);
        ngx_http_run_posted_requests(c);
    }
}


/*
 * Post the request-body phase to the location's thread pool, including the
 * submission of body unless that is NULL.  NGX_DONE: the request resumes in
 * ngx_http_coraza_thread_event_handler().  NGX_DECLINED: no pool, the pool's
 * queue is full (max_queue), or a case that must stay inline; the caller does
 * the same work inline, as without a pool.
 */
static ngx_int_t
ngx_http_coraza_post_request_body_phase(ngx_http_coraza_ctx_t *ctx,
    ngx_http_request_t *r, ngx_http_request_body_t *body)
{
    ngx_http_coraza_conf_t        *mcf;
    ngx_thread_task_t             *task;
    ngx_http_coraza_thread_ctx_t  *tc;

    mcf = ngx_http_get_module_loc_conf(r, ngx_http_coraza_module);
    if (mcf == NULL || mcf->thread_pool == NULL) {
        return NGX_DECLINED;
    }

    /*
     * An error_page re-entry stays inline: with body access it must yield
     * before phase 2, a temp file's offset is not its size any more once the
     * first pass has proxied the body, and an error page should not wait for
     * unrelated tasks.
     */
    if (r->error_page) {
        return NGX_DECLINED;
    }

#if (nginx_version < 1025004)
    /*
     * Without r->main->terminated the completion handler cannot tell that the
     * main request is gone, so subrequests stay inline on these versions.
     */
    if (r != r->main) {
        return NGX_DECLINED;
    }
#endif

    task = ngx_thread_task_alloc(r->pool, sizeof(ngx_http_coraza_thread_ctx_t));
    if (task == NULL) {
        return NGX_DECLINED;
    }
    tc = task->ctx;
    tc->tx = ctx->coraza_transaction;
    tc->body = body;
    tc->pret = CORAZA_ERROR;

    if (body != NULL && body->temp_file != NULL) {
        tc->chunk = ngx_palloc(r->pool,
                               NGX_HTTP_CORAZA_REQUEST_BODY_FILE_CHUNK_SIZE);
        if (tc->chunk == NULL) {
            return NGX_DECLINED;
        }
    }

    task->handler = ngx_http_coraza_thread_handler;
    task->event.handler = ngx_http_coraza_thread_event_handler;
    task->event.data = r;
    task->event.log = r->connection->log;

    if (ngx_thread_task_post(mcf->thread_pool, task) != NGX_OK) {
        /* ngx_thread_task_post() has logged "thread pool queue overflow" */
        if (tc->chunk != NULL) {
            (void) ngx_pfree(r->pool, tc->chunk);
        }
        return NGX_DECLINED;
    }

    ngx_add_timer(&task->event, NGX_HTTP_CORAZA_THREAD_TIMEOUT);

    ctx->phase2_pending = 1;
    r->main->blocked++;
    r->aio = 1;
    r->write_event_handler = ngx_http_core_run_phases;

    return NGX_DONE;
}
#endif


/*
 * Finish the request-body phase after any body submission.  This must also run
 * when request-body access is off: Coraza still evaluates phase-2 rules on
 * headers, URI arguments and other non-body variables in that case.
 */
static ngx_int_t
ngx_http_coraza_process_request_body_phase(ngx_http_coraza_ctx_t *ctx,
    ngx_http_request_t *r)
{
    int pret;
    int ret;

#if (NGX_THREADS)
    if (ctx->phase2_done) {
        pret = ctx->phase2_pret;
    } else {
        pret = coraza_process_request_body(ctx->coraza_transaction);
    }
    ctx->phase2_finished = 1;
#else
    pret = coraza_process_request_body(ctx->coraza_transaction);
#endif
    if (ngx_http_coraza_process_body_failed(pret))
    {
        /*
         * The engine could not evaluate phase 2; no interruption is set,
         * so the poll below would let the body through uninspected.  Fail
         * closed rather than inspect nothing while nginx forwards the body.
         */
        ngx_log_error(NGX_LOG_ERR, r->connection->log, 0,
            "coraza: request body phase processing failed");
        ctx->intervention_triggered = 1;
        return NGX_HTTP_INTERNAL_SERVER_ERROR;
    }

    ret = ngx_http_coraza_poll_after_process(ctx, r, 0, pret);
    if (r->error_page) {
        return NGX_DECLINED;
    }
    if (ret < 0) {
        /* NGX_ERROR from the intervention handler: fail closed. */
        ctx->intervention_triggered = 1;
        return NGX_HTTP_INTERNAL_SERVER_ERROR;
    }
    if (ret > 0) {
        ctx->intervention_triggered = 1;
        return ret;
    }

    return NGX_DECLINED;
}


/*
 * Submit a file-buffered request body in reusable 64 KiB chunks.  Opening a
 * separate descriptor keeps ngx_read_file() from changing nginx's file offset
 * state on platforms without pread(); nginx may still need its descriptor to
 * forward the same body upstream after inspection.
 */
static ngx_int_t
ngx_http_coraza_append_request_body_file(ngx_http_coraza_ctx_t *ctx,
    ngx_http_request_t *r, ngx_temp_file_t *temp_file)
{
    ngx_file_t  file;
    u_char     *data;
    off_t       body_size;
    off_t       offset;
    size_t      size;
    ssize_t     n;
    ngx_int_t   rc;
    ngx_int_t   ret;

    body_size = temp_file->file.offset;
    if (body_size == 0) {
        return NGX_OK;
    }

    if (body_size < 0) {
        ngx_log_error(NGX_LOG_ERR, r->connection->log, 0,
            "coraza: invalid file-buffered request body size");
        ctx->intervention_triggered = 1;
        return NGX_HTTP_INTERNAL_SERVER_ERROR;
    }

    ngx_memzero(&file, sizeof(ngx_file_t));
    file.name = temp_file->file.name;
    file.log = r->connection->log;
    file.fd = ngx_open_file(file.name.data, NGX_FILE_RDONLY,
                            NGX_FILE_OPEN, 0);

    if (file.fd == NGX_INVALID_FILE) {
        ngx_log_error(NGX_LOG_ERR, r->connection->log, ngx_errno,
            ngx_open_file_n " \"%V\" failed", &file.name);
        ctx->intervention_triggered = 1;
        return NGX_HTTP_INTERNAL_SERVER_ERROR;
    }

    data = ngx_http_coraza_request_body_file_chunk;

    offset = 0;
    rc = NGX_OK;

    while (offset < body_size) {
        if (body_size - offset
            > (off_t) NGX_HTTP_CORAZA_REQUEST_BODY_FILE_CHUNK_SIZE)
        {
            size = NGX_HTTP_CORAZA_REQUEST_BODY_FILE_CHUNK_SIZE;
        } else {
            size = (size_t) (body_size - offset);
        }

        n = ngx_read_file(&file, data, size, offset);
        if (n == NGX_ERROR) {
            rc = NGX_HTTP_INTERNAL_SERVER_ERROR;
            goto done;
        }

        if (n == 0) {
            ngx_log_error(NGX_LOG_ERR, r->connection->log, 0,
                "coraza: file-buffered request body ended at %O of %O bytes",
                offset, body_size);
            rc = NGX_HTTP_INTERNAL_SERVER_ERROR;
            goto done;
        }

        if (coraza_append_request_body(ctx->coraza_transaction, data,
                                       (int) n) != 0)
        {
            ngx_log_error(NGX_LOG_ERR, r->connection->log, 0,
                "coraza: failed to append file-buffered request body chunk "
                "for inspection");
            rc = NGX_HTTP_INTERNAL_SERVER_ERROR;
            goto done;
        }

        offset += n;

        if (offset < body_size) {
            ret = ngx_http_coraza_process_intervention(ctx, r, 0);
            /*
             * On an error_page re-entry pass a prior intervention has
             * already been finalized, so yield instead of finalizing
             * again -- the same treatment as the final poll below and as
             * the two body-filter poll sites.  Yield explicitly rather
             * than falling through to the cleanup with rc still NGX_OK,
             * which would report the whole body inspected while the
             * remaining chunks were never appended.
             */
            if (r->error_page) {
                rc = NGX_DECLINED;
                goto done;
            }
            if (ret < 0) {
                rc = NGX_HTTP_INTERNAL_SERVER_ERROR;
                goto done;
            }
            if (ret > 0) {
                ctx->intervention_triggered = 1;
                rc = ret;
                goto done;
            }
        }
    }

done:

    if (ngx_close_file(file.fd) == NGX_FILE_ERROR) {
        ngx_log_error(NGX_LOG_ALERT, r->connection->log, ngx_errno,
            ngx_close_file_n " \"%V\" failed", &file.name);
    }

    /*
     * NGX_DECLINED is the deliberate error_page-re-entry yield above, not a
     * failure: the sibling poll sites yield without arming the flag, so this
     * one must not arm it either.
     */
    if (rc != NGX_OK && rc != NGX_DECLINED) {
        ctx->intervention_triggered = 1;
    }

    return rc;
}


ngx_int_t
ngx_http_coraza_pre_access_handler(ngx_http_request_t *r)
{
    ngx_http_coraza_ctx_t   *ctx;
    ngx_http_coraza_conf_t  *mcf;
    ngx_int_t               header_rc;

    dd("catching a new _preaccess_ phase handler");

    mcf = ngx_http_get_module_loc_conf(r, ngx_http_coraza_module);
    if (mcf == NULL || mcf->enable != 1)
    {
        dd("CORAZA not enabled... returning");
        return NGX_DECLINED;
    }

    header_rc = ngx_http_coraza_request_headers(r, 0);
    if (header_rc != NGX_DECLINED) {
        return header_rc;
    }

    ctx = ngx_http_get_module_ctx(r, ngx_http_coraza_module);

    dd("recovering ctx: %p", ctx);

    if (ctx == NULL)
    {
        dd("ctx is null; Nothing we can do, returning an error.");
        return NGX_HTTP_INTERNAL_SERVER_ERROR;
    }

    if (ctx->intervention_triggered) {
        return NGX_DECLINED;
    }

#if (NGX_THREADS)
    if (ctx->phase2_pending) {
        return NGX_DONE;  /* woken up while the thread still runs */
    }
    if (ctx->phase2_done && !ctx->phase2_finished) {
        return ngx_http_coraza_process_request_body_phase(ctx, r);
    }
    if (ctx->phase2_finished) {
        return NGX_DECLINED;
    }
#endif

    if (ctx->waiting_more_body == 1)
    {
        dd("waiting for more data before proceed. / count: %d",
            r->main->count);

        return NGX_DONE;
    }

    /*
     * Request-header processing has already run above, so
     * libcoraza can now answer whether request-body bytes are accessible for
     * this transaction.  When access is off, leave body_requested clear and
     * let the eventual content handler read/forward the body; Coraza discards
     * those bytes, so reading them here would only add buffering, copies and
     * cgo crossings.
     *
     * body_requested also records that this predicate was true.  On the
     * NGX_AGAIN resume path it prevents a second predicate call and a second
     * ngx_http_read_client_request_body() call.
     */
    if (ctx->body_requested == 0)
    {
        ngx_int_t rc = NGX_OK;

        if (!ngx_http_coraza_is_request_body_accessible(
                ctx->coraza_transaction))
        {
#if (NGX_THREADS)
            if (ngx_http_coraza_post_request_body_phase(ctx, r, NULL)
                == NGX_DONE)
            {
                return NGX_DONE;
            }
#endif
            return ngx_http_coraza_process_request_body_phase(ctx, r);
        }

        ctx->body_requested = 1;

        dd("asking for the request body, if any. Count: %d",
            r->main->count);
        r->request_body_in_persistent_file = 1;
        if (!r->request_body_in_file_only) {
            /* Keep a file-backed body available through the request lifetime
             * when nginx chooses to spill it outside request_body_in_file_only.
             */
            r->request_body_in_clean_file = 1;
        }

        rc = ngx_http_read_client_request_body(r,
            ngx_http_coraza_request_read);
        if (rc == NGX_ERROR || rc >= NGX_HTTP_SPECIAL_RESPONSE) {
#if (nginx_version < 1002006) ||                                             \
    (nginx_version >= 1003000 && nginx_version < 1003009)
            r->main->count--;
#endif

            return rc;
        }
        if (rc == NGX_AGAIN)
        {
            dd("nginx is asking us to wait for more data.");

            ctx->waiting_more_body = 1;
            return NGX_DONE;
        }
    }

    if (ctx->waiting_more_body == 0 && ctx->body_submitted == 0)
    {
        int ret = 0;
        int already_inspected = 0;
        ngx_int_t rc;

        dd("request body phase is ready to be processed");

        if (r->request_body == NULL) {
            /*
             * Nothing to submit (e.g. body access predicate flipped between
             * checks, or nginx never allocated a request_body). Nothing was
             * sent to Coraza, so there is no submission to mark: leave
             * body_submitted clear and let the phase continue normally.
             */
            return NGX_DECLINED;
        }

        /*
         * Mark the body as submitted before doing the append/process work so
         * that any re-entry into this handler on the same request (e.g. a
         * later PREACCESS-phase module re-running the phase) short-circuits
         * above instead of re-appending the body and doubling it in the
         * engine (duplicated REQUEST_BODY/ARGS_POST, halved effective
         * SecRequestBodyLimit, phase 2 evaluated twice).
         */
        ctx->body_submitted = 1;

#if (NGX_THREADS)
        if (ngx_http_coraza_post_request_body_phase(ctx, r, r->request_body)
            == NGX_DONE)
        {
            return NGX_DONE;
        }
#endif

        ngx_chain_t *chain = r->request_body->bufs;

        /* TODO: send chunks to Coraza as they arrive instead of waiting
         * for the full body, to reduce latency on large requests. */

        r->write_event_handler = ngx_http_core_run_phases;

        if (r->request_body->temp_file != NULL) {
            /*
             * Request body was saved to a file, probably we don't have a
             * copy of it in memory.
             *
             * We request a persistent file and set clean_file unless nginx
             * has already selected file_only. Before this callback, nginx's
             * request-body filter writes remaining bufs to temp_file and
             * clears them; when no temp_file exists, the bufs remain in
             * memory. This callback reads the corresponding source.
             */
            dd("request body inspection: file");

            rc = ngx_http_coraza_append_request_body_file(ctx, r,
                    r->request_body->temp_file);
            if (rc != NGX_OK) {
                return rc;
            }

            already_inspected = 1;
        } else {
            dd("inspection request body in memory.");
        }

        while (chain && !already_inspected)
        {
            u_char *data = chain->buf->pos;
            size_t  blen = (size_t) (chain->buf->last - data);

            /*
             * coraza_append_request_body takes an int length; guard the
             * narrowing so a >INT_MAX chunk cannot wrap negative and have
             * the engine inspect the wrong span. Fail closed.
             */
            if (blen > INT_MAX) {
                ngx_log_error(NGX_LOG_ERR, r->connection->log, 0,
                    "coraza: request body chunk too large to inspect");
                ctx->intervention_triggered = 1;
                return NGX_HTTP_INTERNAL_SERVER_ERROR;
            }

            /*
             * A non-zero return means the chunk was not appended, so the
             * engine would inspect a shorter body than nginx forwards
             * upstream (a request-smuggling-style bypass). Fail closed.
             * (libcoraza signals failure with a positive sentinel, so test
             * != 0, not < 0.)
             */
            if (blen > 0
                && coraza_append_request_body(ctx->coraza_transaction, data,
                                              blen) != 0)
            {
                ngx_log_error(NGX_LOG_ERR, r->connection->log, 0,
                    "coraza: failed to append request body chunk for inspection");
                ctx->intervention_triggered = 1;
                return NGX_HTTP_INTERNAL_SERVER_ERROR;
            }

            if (chain->buf->last_buf) {
                break;
            }
            chain = chain->next;

            /* Check for intervention after each chunk for prompt detection */
            ret = ngx_http_coraza_process_intervention(ctx, r, 0);
            /*
             * If nginx has already started streaming the error page body
             * after a prior intervention, do not attempt another finalize.
             */
            if (r->error_page) {
                return NGX_DECLINED;
            }
            if (ret < 0) {
                /* NGX_ERROR from the intervention handler: fail closed. */
                ctx->intervention_triggered = 1;
                return NGX_HTTP_INTERNAL_SERVER_ERROR;
            }
            if (ret > 0) {
                ctx->intervention_triggered = 1;
                return ret;
            }
        }

        /**
         * At this point, all the request body was sent to CORAZA
         * and we want to make sure that all the request body inspection
         * happened; consequently we have to check if CORAZA have
         * returned any kind of intervention.
         */

        /* Check for body limit intervention before processing rules. */
        ret = ngx_http_coraza_process_intervention(ctx, r, 0);
        if (r->error_page) {
            return NGX_DECLINED;
        }
        if (ret < 0) {
            /* NGX_ERROR from the intervention handler: fail closed. */
            ctx->intervention_triggered = 1;
            return NGX_HTTP_INTERNAL_SERVER_ERROR;
        }
        if (ret > 0) {
            ctx->intervention_triggered = 1;
            return ret;
        }

        return ngx_http_coraza_process_request_body_phase(ctx, r);
    }

    dd("Nothing to add on the body inspection, reclaiming a NGX_DECLINED");
    return NGX_DECLINED;
}
