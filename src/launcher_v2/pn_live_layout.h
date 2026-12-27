/* SPDX-License-Identifier: MIT
 * Firmware-owned addresses before detach only. The primary release still
 * comes from the build's selected stock header. Alternate addresses were
 * recovered from the mounted drive and matched to the stock constructors.
 * The private resident keeps its own address space and ABI. */
#ifndef PN_LIVE_LAYOUT_H
#define PN_LIVE_LAYOUT_H

struct pnl_live_layout {
    uint32_t v_ttbr;
    uint32_t v_current;
    uint32_t v_execute;
    uint32_t v_protect;
    uint32_t v_drivers;
    uint32_t v_mounts;
    uint32_t v_locks;
    uint32_t v_files;
    uint32_t v_device;
    uint32_t v_table_slot;
    uint32_t v_list_mutex;
    uint32_t v_serial_mutex;
    uint32_t v_drive_head;
    uint32_t v_special_drive;
    uint32_t v_native_preemption;
    uint32_t v_native_unmount;
    uint32_t v_native_mount;
#ifdef PNL_LOG_CLOSE
    uint32_t v_log_state;
    uint32_t v_log_stream;
    uint32_t v_log_queue;
    uint32_t v_log_descriptors;
    uint32_t v_log_close;
    uint32_t v_log_request;
    uint32_t v_log_worker;
#endif
    uint32_t rel[27], fx[5];
};

static const struct pnl_live_layout primary_layout = {.v_ttbr = TTBR,
                                                      .v_current = CURRENT,
                                                      .v_execute = EXECUTE,
                                                      .v_protect = PROTECT,
                                                      .v_drivers = DRIVERS,
                                                      .v_mounts = MOUNTS,
                                                      .v_locks = LOCKS,
                                                      .v_files = FILES,
                                                      .v_device = DEVICE,
                                                      .v_table_slot = TABLE_SLOT,
                                                      .v_list_mutex = LIST_MUTEX,
                                                      .v_serial_mutex = SERIAL_MUTEX,
                                                      .v_drive_head = DRIVE_HEAD,
                                                      .v_special_drive = SPECIAL_DRIVE,
                                                      .v_native_preemption = PNL_NATIVE_PREEMPTION,
                                                      .v_native_unmount = PNL_NATIVE_UNMOUNT,
                                                      .v_native_mount = PNL_NATIVE_MOUNT,
#ifdef PNL_LOG_CLOSE
                                                      .v_log_state = PNL_LOG_STATE,
                                                      .v_log_stream = PNL_LOG_STREAM,
                                                      .v_log_queue = PNL_LOG_QUEUE,
                                                      .v_log_descriptors = PNL_LOG_DESCRIPTORS,
                                                      .v_log_close = PNL_LOG_CLOSE,
                                                      .v_log_request = PNL_LOG_REQUEST,
                                                      .v_log_worker = PNL_LOG_WORKER,
#endif
                                                      .rel = PNL_REL_OPS,
                                                      .fx = PNL_DEVICE_OPS};

#ifdef PN_UNIFIED
struct pnl_live_window {
    uint32_t address, size, crc;
};
#ifdef PNL_CX_EXACT_ABI
#define PNL_PEER_SIGNATURE 0x103b1e60u
static const struct pnl_live_layout peer_layout = {
    .v_ttbr = 0x113ac000u,
    .v_current = 0x1146f614u,
    .v_execute = 0x1146f61cu,
    .v_protect = 0x1146fb0cu,
    .v_drivers = 0x114a3d8cu,
    .v_mounts = 0x114a42dcu,
    .v_locks = 0x114a446cu,
    .v_files = 0x114a45b0u,
    .v_device = 0x114a46a0u,
    .v_table_slot = 0x113ef63cu,
    .v_list_mutex = 0x113ef73cu,
    .v_serial_mutex = 0x113ef740u,
    .v_drive_head = 0x113ef744u,
    .v_special_drive = 0x113ef748u,
    .v_native_preemption = 0x10338130u,
    .v_native_unmount = 0x10444ba8u,
    .v_native_mount = 0x10444f9cu,
    .v_log_state = 0x113b301cu,
    .v_log_stream = 0x1143b200u,
    .v_log_queue = 0x11440a14u,
    .v_log_descriptors = 0x114a3a44u,
    .v_log_close = 0x1007e364u,
    .v_log_request = 0x1007e1e0u,
    .v_log_worker = 0x10081728u,
    .rel = {0x1046e72cu, 0x1046e814u, 0x1046e8b8u, 0x1046e984u, 0x1046eee4u, 0x1046f030u,
            0x1046f24cu, 0x1046f50cu, 0x1046fa18u, 0x1047021cu, 0x10470b74u, 0x104709e4u,
            0x1047085cu, 0x1046f73cu, 0x1046f914u, 0x1046fdccu, 0x1046ff94u, 0x1046fc90u,
            0x104702d0u, 0x1047053cu, 0x104706e8u, 0x1046eb48u, 0x1046ea04u, 0x1046ecc4u,
            0x10470f2cu, 0x10471158u, 0x104711bcu},
    .fx = {0x10448e3cu, 0x10448ee4u, 0x10448fc0u, 0x104490bcu, 0x1044929cu}};
static const struct pnl_live_window peer_code[] = {
    {0x10000020u, 4u, 0x2ddf5939u},  {0x10338130u, 32u, 0x5d67ae87u},
    {0x10444ba8u, 32u, 0xe2177936u}, {0x10444f9cu, 32u, 0x9a67f381u},
    {0x1007e364u, 32u, 0x5291ff8u},  {0x1007e1e0u, 32u, 0xacf8c116u},
    {0x10081728u, 32u, 0x4ebe3744u},
};
#else
#define PNL_PEER_SIGNATURE 0x102dbf20u
static const struct pnl_live_layout peer_layout = {
    .v_ttbr = 0x10aa0000u,
    .v_current = 0x10b2db34u,
    .v_execute = 0x10b2db3cu,
    .v_protect = 0x10b2e02cu,
    .v_drivers = 0x10b622b4u,
    .v_mounts = 0x10b62804u,
    .v_locks = 0x10b62994u,
    .v_files = 0x10b62ad8u,
    .v_device = 0x10b62bc8u,
    .v_table_slot = 0x10ac6dc4u,
    .v_list_mutex = 0x10ac6ec8u,
    .v_serial_mutex = 0x10ac6eccu,
    .v_drive_head = 0x10ac6ed0u,
    .v_special_drive = 0x10ac6ed4u,
    .v_native_preemption = 0x10271644u,
    .v_native_unmount = 0x1036b928u,
    .v_native_mount = 0x1036bd1cu,
    .rel = {0x103946e8u, 0x103947d0u, 0x10394874u, 0x10394940u, 0x10394ea0u, 0x10394fecu,
            0x10395208u, 0x103954c8u, 0x103959d4u, 0x103961d8u, 0x10396b30u, 0x103969a0u,
            0x10396818u, 0x103956f8u, 0x103958d0u, 0x10395d88u, 0x10395f50u, 0x10395c4cu,
            0x1039628cu, 0x103964f8u, 0x103966a4u, 0x10394b04u, 0x103949c0u, 0x10394c80u,
            0x10396ee8u, 0x10397114u, 0x10397178u},
    .fx = {0x1036fae4u, 0x1036fb8cu, 0x1036fc68u, 0x1036fd64u, 0x1036ff44u}};
static const struct pnl_live_window peer_code[] = {
    {0x103b1a94u, 96u, 0xcd33f365u},   {0x103b1f84u, 84u, 0xcf9fbf34u},
    {0x103b267cu, 116u, 0xab5b7346u},  {0x103b2588u, 244u, 0x1c823781u},
    {0x103b2128u, 272u, 0x9bebcf9bu},  {0x103b207cu, 124u, 0x65800479u},
    {0x103b2898u, 312u, 0xdb216f2au},  {0x103b1ebcu, 80u, 0x837fb7beu},
    {0x1039a15cu, 136u, 0x11746d33u},  {0x1039a3dcu, 240u, 0xffacc6abu},
    {0x103972acu, 388u, 0x992752e9u},  {0x10394874u, 204u, 0x7515f723u},
    {0x10399808u, 132u, 0xbc44f9f0u},  {0x1036d9a0u, 260u, 0x586b00b6u},
    {0x1036a934u, 88u, 0xed50a121u},   {0x1036a720u, 68u, 0x982b26adu},
    {0x1036a98cu, 136u, 0xaa8fdf47u},  {0x1036d0b4u, 44u, 0x618fafcfu},
    {0x1036bd1cu, 1816u, 0x7d1b9686u}, {0x1036c434u, 1348u, 0xfefdf27au},
    {0x1036b928u, 340u, 0xd7f66d73u},  {0x102dcde8u, 36u, 0x3b7989b6u},
    {0x103b80e8u, 100u, 0x8a5c5aa6u},  {0x102dcdc0u, 4u, 0x1495b665u},
    {0x10271644u, 176u, 0xc14b9823u},  {0x102dd200u, 200u, 0x5981513u},
    {0x10271234u, 220u, 0x429311e8u},  {0x103b83e0u, 64u, 0xb25abe98u},
    {0x102dcfc8u, 136u, 0x27724320u},  {0x1001189cu, 80u, 0xf3e99656u},
    {0x1019d518u, 56u, 0xf96cc429u},
};
#endif
#endif

static inline const struct pnl_live_layout* pnl_native(void) {
#ifdef PN_UNIFIED
    if (*(const volatile uint32_t*)0x10000020u == PNL_PEER_SIGNATURE)
        return &peer_layout;
#endif
    return &primary_layout;
}
#endif
