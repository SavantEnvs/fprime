// Fuzz Svc::Ccsds::Cfdp::CfdpManager's receive side: CFDP PDUs (CCSDS 727.0-B) arriving on dataIn, as
// FprimeRouter hands over FW_PACKET_FILE packets: PDU header, Metadata (with its TLVs and the
// destination path), File Data, EOF, ACK, NAK and FIN directives, through the class 1 / class 2
// receive state machines, file writes and the end-of-file CRC check. The 1 Hz scheduler port that
// drives the engine's timers, NAK/ACK retransmission and CRC calculation is invoked as the input says.
// Input layout: a sequence of [2-byte big-endian length][chunk]; a chunk's first byte is a control
// byte (bit 0: channel / dataIn port, bit 1: run one 1 Hz cycle after this PDU), the rest is the
// buffer handed to dataIn (2-byte packet descriptor first). After the last chunk, 8 more 1 Hz cycles
// run so timers expire (ack_timer 1 s, inactivity_timer 3 s for the fuzz channels).
// Received files: both channels' rx_dir and tmp_dir are a per-process sandbox,
// $TMPDIR/fprime_fuzz_cfdp_<pid>/; the component's own rx_dir containment check confines every
// Metadata destination path to it (relative paths resolve inside it). The sandbox is emptied after
// each input. Every other parameter keeps its FPP default.
// No state crosses inputs: each input gets a freshly constructed, configured CfdpManager, torn down
// with cleanup() (engine) and deinit() (message queues).
#include <CfdpManagerTesterBase.hpp>
#include <Fw/Types/MallocAllocator.hpp>
#include <Svc/Ccsds/CfdpManager/CfdpManager.hpp>
#include <ftw.h>
#include <sys/stat.h>
#include <cstdio>
#include <memory>
#include <string>
#include "fuzz_chunks.hpp"
#include "fuzz_common.hpp"

namespace {
// $TMPDIR/fprime_fuzz_cfdp_<pid> (absolute), created once per process.
const std::string& sandboxDir() {
    static const std::string dir = [] {
        std::string d = MayhemFuzz::scratchDir() + "/fprime_fuzz_cfdp_" + std::to_string(getpid());
        mkdir(d.c_str(), 0700);
        return d;
    }();
    return dir;
}

int removeEntry(const char* path, const struct stat*, int, struct FTW* ftw) {
    if (ftw->level > 0) {
        remove(path);
    }
    return 0;
}

// Remove everything the component created under the sandbox during this input (depth-first).
void emptySandbox() {
    nftw(sandboxDir().c_str(), removeEntry, 16, FTW_DEPTH | FTW_PHYS);
}
}  // namespace

namespace Svc {
namespace Ccsds {
namespace Cfdp {
// Named CfdpManagerTester: the component and its autocoded base befriend that class.
class CfdpManagerTester : public CfdpManagerTesterBase {
  public:
    MayhemFuzz::BufferPool pool;  // declared before the component: outlives it
    Fw::MallocAllocator allocator;
    CfdpManager component;
    CfdpManagerTester() : CfdpManagerTesterBase("CfdpManagerTester", 8), component("CfdpManager") {
        this->init();
        this->component.init(16, 0);
        for (FwIndexType i = 0; i < NumChannels; i++) {
            this->connect_to_dataIn(i, this->component.get_dataIn_InputPort(i));
            this->component.set_dataInReturn_OutputPort(i, this->get_from_dataInReturn(i));
            this->component.set_dataOut_OutputPort(i, this->get_from_dataOut(i));
            this->component.set_bufferAllocate_OutputPort(i, this->get_from_bufferAllocate(i));
            this->component.set_bufferDeallocate_OutputPort(i, this->get_from_bufferDeallocate(i));
        }
        this->connect_to_run1Hz(0, this->component.get_run1Hz_InputPort(0));
        this->component.set_prmGetOut_OutputPort(0, this->get_from_prmGetOut(0));
        // logOut/logTextOut/tlmOut stay unconnected: nothing is recorded (fixed-size tester histories).
        Fw::ParamValid valid;
        ChannelArrayParams config = this->component.paramGet_ChannelConfig(valid);
        for (FwSizeType i = 0; i < NumChannels; i++) {
            config[i].set_rx_dir(Fw::String(sandboxDir().c_str()));
            config[i].set_tmp_dir(Fw::String(sandboxDir().c_str()));
            config[i].set_ack_timer(1);
            config[i].set_inactivity_timer(3);
        }
        this->paramSet_ChannelConfig(config, Fw::ParamValid::VALID);
        this->component.loadParameters();
        this->component.configure(this->allocator, 10);
    }
    ~CfdpManagerTester() {
        this->component.cleanup();
        // deinit() tears down the component's message queues (their storage is not freed otherwise).
        this->component.deinit();
    }
    Fw::Buffer from_bufferAllocate_handler(FwIndexType, FwSizeType size) override {
        return Fw::Buffer(this->pool.get(size), static_cast<Fw::Buffer::SizeType>(size));
    }
    // Outgoing PDUs (ACK/NAK/FIN) are dropped; their buffers stay in the pool until the input ends.
    void from_dataOut_handler(FwIndexType, Fw::Buffer&) override {}
    void from_bufferDeallocate_handler(FwIndexType, Fw::Buffer&) override {}
    void from_dataInReturn_handler(FwIndexType, Fw::Buffer&) override {}
    void drain() {
        while (this->component.m_queue.getMessagesAvailable() > 0) {
            this->component.doDispatch();
        }
        this->clearHistory();
    }
    void cycle() {
        this->invoke_to_run1Hz(0, 0);
        this->drain();
    }
    void feed(std::vector<U8>& chunk) {
        if (chunk.empty()) {
            return;
        }
        const U8 control = chunk[0];
        // Exact-size heap copy of the PDU bytes, so ASan sees any read past the end.
        std::vector<U8> pdu(chunk.begin() + 1, chunk.end());
        Fw::Buffer buffer(pdu.empty() ? nullptr : pdu.data(), static_cast<Fw::Buffer::SizeType>(pdu.size()));
        this->invoke_to_dataIn(control & 1, buffer);
        this->drain();
        if (control & 2) {
            this->cycle();
        }
    }
};
}  // namespace Cfdp
}  // namespace Ccsds
}  // namespace Svc

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
    {
        std::unique_ptr<Svc::Ccsds::Cfdp::CfdpManagerTester> tester(new Svc::Ccsds::Cfdp::CfdpManagerTester());
        MayhemFuzz::forEachChunk(data, size, [&](std::vector<U8>& c) { tester->feed(c); });
        for (int i = 0; i < 8; i++) {
            tester->cycle();
        }
    }  // the component (and any file it still has open) is destroyed here
    emptySandbox();
    return 0;
}
