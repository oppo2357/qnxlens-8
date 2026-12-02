/*
 * QNXLens 8.0 — Native QNX Neutrino 8.0 Resource Manager Telemetry Agent
 * Mounts /dev/qnxlens/telemetry using resmgr_attach(), drops root privileges via
 * procmgr_ability() + secpol_transition_type(), and emits structured slog2 logs.
 *
 * Build with QNX SDP 8.0:
 *   source ~/qnx800/qnxsdp-env.sh
 *   make ARCH=x86_64   # or ARCH=aarch64le
 */

#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <time.h>

#ifdef __QNX__
#include <sys/dispatch.h>
#include <sys/iofunc.h>
#include <sys/neutrino.h>
#include <sys/procmgr.h>
#include <sys/slog2.h>
#include <secpol/secpol.h>
#endif

#define TELEMETRY_MOUNT_PATH "/dev/qnxlens/telemetry"

#ifdef __QNX__
static slog2_buffer_t g_slog_buf = NULL;
static uint64_t g_read_count = 0;

static int io_read_telemetry(resmgr_context_t *ctp, io_read_t *msg, RESMGR_OCB_T *ocb) {
    int status = iofunc_read_verify(ctp, msg, ocb, NULL);
    if (status != EOK) {
        return status;
    }
    if ((msg->i.xtype & _IO_XTYPE_MASK) != _IO_XTYPE_NONE) {
        return ENOSYS;
    }

    char payload[512];
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    g_read_count++;

    int len = snprintf(
        payload,
        sizeof(payload),
        "{\"agent\":\"qnxlens-8\",\"mount\":\"%s\",\"pid\":%d,\"uptime_ns\":%lld,\"reads\":%llu,\"qnx\":8.0}\n",
        TELEMETRY_MOUNT_PATH,
        (int)getpid(),
        (long long)ts.tv_sec * 1000000000LL + (long long)ts.tv_nsec,
        (unsigned long long)g_read_count
    );

    if (ocb->offset >= len) {
        _IO_SET_READ_NBYTES(ctp, 0);
        return EOK;
    }

    size_t nleft = (size_t)(len - ocb->offset);
    size_t nbytes = (msg->i.nbytes < nleft) ? (size_t)msg->i.nbytes : nleft;

    MsgReply(ctp->rcvid, (long)nbytes, payload + ocb->offset, nbytes);
    ocb->offset += (off_t)nbytes;
    ocb->attr->flags |= IOFUNC_ATTR_ATIME;

    if (g_slog_buf != NULL) {
        slog2f(g_slog_buf, 100, SLOG2_INFO, "Served telemetry read #%llu (%zu bytes)",
               (unsigned long long)g_read_count, nbytes);
    }
    return _RESMGR_NOREPLY;
}

static void drop_privileges_qnx8(void) {
    /* Lock down process manager abilities to least privilege after resmgr_attach */
    (void)procmgr_ability(
        0,
        PROCMGR_ADN_NONROOT | PROCMGR_AOP_DENY | PROCMGR_AID_EOL
    );
    /* Transition into QNX 8.0 secpol domain if policy is active */
    (void)secpol_transition_type(NULL, "qnxlens_t", 0);
}

int main(void) {
    slog2_buffer_set_config_t cfg = {0};
    cfg.num_buffers = 1;
    cfg.buffer_set_name = "qnxlens_agent";
    cfg.verbosity_level = SLOG2_INFO;
    cfg.buffer_config[0].buffer_name = "telemetry";
    cfg.buffer_config[0].num_pages = 2;
    (void)slog2_register(&cfg, &g_slog_buf, 0);

    dispatch_t *dpp = dispatch_create_channel(-1, DISPATCH_FLAG_NOLOCK);
    if (dpp == NULL) {
        perror("dispatch_create_channel");
        return EXIT_FAILURE;
    }

    resmgr_attr_t rattr;
    memset(&rattr, 0, sizeof(rattr));
    rattr.nparts_max = 1;
    rattr.msg_max_size = 2048;

    static resmgr_connect_funcs_t connect_funcs;
    static resmgr_io_funcs_t io_funcs;
    static iofunc_attr_t attr;

    iofunc_func_init(_RESMGR_CONNECT_NFUNCS, &connect_funcs, _RESMGR_IO_NFUNCS, &io_funcs);
    io_funcs.read = io_read_telemetry;
    iofunc_attr_init(&attr, S_IFREG | 0444, NULL, NULL);

    int id = resmgr_attach(dpp, &rattr, TELEMETRY_MOUNT_PATH, _FTYPE_ANY, 0,
                           &connect_funcs, &io_funcs, &attr);
    if (id == -1) {
        perror("resmgr_attach");
        return EXIT_FAILURE;
    }

    drop_privileges_qnx8();
    if (g_slog_buf != NULL) {
        slog2c(g_slog_buf, 100, SLOG2_INFO, "QNXLens 8.0 resource manager mounted at /dev/qnxlens/telemetry");
    }

    dispatch_context_t *ctp = dispatch_context_alloc(dpp);
    if (ctp == NULL) {
        perror("dispatch_context_alloc");
        return EXIT_FAILURE;
    }

    while (1) {
        if ((ctp = dispatch_block(ctp)) == NULL) {
            perror("dispatch_block");
            break;
        }
        dispatch_handler(ctp);
    }
    return EXIT_SUCCESS;
}
#else
int main(void) {
    printf("QNXLens 8.0 target agent requires QNX SDP 8.0 (qcc -Vgcc_ntox86_64 or -Vgcc_ntoaarch64le).\n");
    return 0;
}
#endif
