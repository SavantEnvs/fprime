// Fuzz Svc::PrmDb loading an uplinked parameter file through its PRM_LOAD_FILE command, then
// PRM_COMMIT_STAGED, through the component's own command port.
// Input layout: byte 0 = flags (bit 0: merge instead of reset; bit 1: send an EMPTY file name,
// the case fixed upstream in 90569d21b7; bit 2: the harness writes the correct leading CRC, the way
// PrmDbImpl's own PRM_SAVE_FILE computes it, so mutations reach the record parser); the rest is the parameter file written to a scratch path.
// Each input gets a freshly constructed PrmDb (empty active and staging databases, IDLE load state),
// so a MERGE load never sees parameters committed by an earlier input.
#include <PrmDbTesterBase.hpp>
#include <Svc/PrmDb/PrmDbImpl.hpp>
#include <Utils/Hash/Hash.hpp>
#include <memory>
#include <vector>
#include "fuzz_common.hpp"

namespace Svc {
// Named PrmDbTester: the autocoded component base befriends that class.
class PrmDbTester : public PrmDbTesterBase {
  public:
    PrmDbImpl component;
    PrmDbTester() : PrmDbTesterBase("PrmDbTester", 64), component("PrmDb") {
        this->init();
        this->component.init(10, 0);
        this->component.configure(MayhemFuzz::scratchPath("save.prm").c_str());
        // File access is fail-closed until a sandbox is configured; use the scratch directory.
        this->component.configureSandbox(MayhemFuzz::scratchDir().c_str());
        this->connect_to_CmdDisp(0, this->component.get_CmdDisp_InputPort(0));
        this->component.set_CmdStatus_OutputPort(0, this->get_from_CmdStatus(0));
        this->component.set_Time_OutputPort(0, this->get_from_Time(0));
        this->component.set_Log_OutputPort(0, this->get_from_Log(0));
        this->component.set_LogText_OutputPort(0, this->get_from_LogText(0));
        this->component.set_Tlm_OutputPort(0, this->get_from_Tlm(0));
        this->connect_to_getPrm(0, this->component.get_getPrm_InputPort(0));
        this->connect_to_setPrm(0, this->component.get_setPrm_InputPort(0));
        this->connect_to_pingIn(0, this->component.get_pingIn_InputPort(0));
        this->component.set_pingOut_OutputPort(0, this->get_from_pingOut(0));
    }
    // deinit() tears down the component's message queue (its storage is not freed otherwise).
    ~PrmDbTester() { this->component.deinit(); }
    void textLogIn(FwEventIdType, const Fw::Time&, const Fw::LogSeverity, const Fw::TextLogString& text) override {
        if (getenv("FPRIME_FUZZ_VERBOSE") != nullptr) {
            fprintf(stderr, "EVR: %s\n", text.toChar());
        }
    }
    void dispatchAll() {
        PrmDbComponentBase& base = this->component;
        while (base.m_queue.getMessagesAvailable() > 0) {
            base.doDispatch();
        }
        this->clearHistory();
    }
    void run(const char* name, bool merge) {
        Fw::String fileName(name);
        this->sendCmd_PRM_LOAD_FILE(0, 1, fileName, merge ? PrmDb_Merge::MERGE : PrmDb_Merge::RESET);
        this->dispatchAll();
        this->sendCmd_PRM_COMMIT_STAGED(0, 2);
        this->dispatchAll();
        // Read back a few parameter IDs through the getPrm port.
        for (FwPrmIdType id = 0; id < 4; id++) {
            Fw::ParamBuffer val;
            this->invoke_to_getPrm(0, id, val);
        }
        this->clearHistory();
    }
};
}  // namespace Svc

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
    static const std::string path = MayhemFuzz::scratchPath("load.prm");
    if (size < 1) {
        return 0;
    }
    const bool merge = (data[0] & 1) != 0;
    const bool emptyName = (data[0] & 2) != 0;
    std::vector<U8> file(data + 1, data + size);
    if ((data[0] & 4) != 0 && file.size() >= 4) {
        Utils::Hash crc;
        crc.update(file.data() + 4, file.size() - 4);
        U32 v = 0;
        crc.finalize(v);
        v = ~v;
        file[0] = static_cast<U8>(v >> 24);
        file[1] = static_cast<U8>(v >> 16);
        file[2] = static_cast<U8>(v >> 8);
        file[3] = static_cast<U8>(v);
    }
    MayhemFuzz::writeFile(path, file.data(), file.size());
    // Fresh component per input: no parameter or load state survives into the next input.
    std::unique_ptr<Svc::PrmDbTester> tester(new Svc::PrmDbTester());
    tester->run(emptyName ? "" : path.c_str(), merge);
    return 0;
}
