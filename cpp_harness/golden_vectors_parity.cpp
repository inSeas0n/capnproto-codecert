// Live C++17 ASan+UBSan parity and CVE-reintroduction oracle for CapnProtoCodeCert.
// Drives real capnproto/capnproto@v1.6.1 (354f098fb7) C++17 libraries (`capnp`, `kj`,
// `kj-async`, `kj-http`, `kj-gzip`) with zero `extern "C"` blocks and zero toy stubs.

#include <capnp/any.h>
#include <capnp/dynamic.h>
#include <capnp/layout.h>
#include <capnp/list.h>
#include <capnp/message.h>
#include <capnp/schema-loader.h>
#include <capnp/schema.capnp.h>
#include <capnp/serialize.h>
#include <kj/async-io.h>
#include <kj/compat/gzip.h>
#include <kj/compat/http.h>
#include <kj/exception.h>
#include <kj/io.h>
#include <kj/timer.h>

#include <sys/wait.h>
#include <unistd.h>

#include <algorithm>
#include <cmath>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <fstream>
#include <iostream>
#include <sstream>
#include <string>
#include <vector>

namespace {

struct VectorRow {
  std::string id;
  std::string invariant;
  uint64_t p1 = 0, p2 = 0, p3 = 0, p4 = 0, p5 = 0, p6 = 0, p7 = 0, p8 = 0, p9 = 0;
  bool flag1 = false, flag2 = false, flag3 = false, flag4 = false, flag5 = false;
  std::vector<uint8_t> bytes;
  bool expectedAccept = false;
};

// Minimal deterministic JSON reader for Lean-emitted `artifacts/golden_vectors.json`.
std::vector<VectorRow> parseGoldenVectors(const std::string& path) {
  std::ifstream in(path);
  if (!in) {
    std::cerr << "ERROR: cannot open vectors file: " << path << "\n";
    std::exit(2);
  }
  std::ostringstream ss;
  ss << in.rdbuf();
  std::string text = ss.str();

  std::vector<VectorRow> rows;
  size_t pos = text.find("\"vectors\"");
  if (pos == std::string::npos) return rows;
  pos = text.find('[', pos);
  if (pos == std::string::npos) return rows;

  auto getStr = [](const std::string& obj, const std::string& key) -> std::string {
    std::string k = "\"" + key + "\": \"";
    size_t i = obj.find(k);
    if (i == std::string::npos) return "";
    i += k.size();
    size_t j = obj.find('"', i);
    return obj.substr(i, j - i);
  };
  auto getU64 = [](const std::string& obj, const std::string& key) -> uint64_t {
    std::string k = "\"" + key + "\": ";
    size_t i = obj.find(k);
    if (i == std::string::npos) return 0;
    i += k.size();
    return std::strtoull(obj.c_str() + i, nullptr, 10);
  };
  auto getBool = [](const std::string& obj, const std::string& key) -> bool {
    std::string k = "\"" + key + "\": ";
    size_t i = obj.find(k);
    if (i == std::string::npos) return false;
    i += k.size();
    return obj.compare(i, 4, "true") == 0;
  };
  auto getBytes = [](const std::string& obj) -> std::vector<uint8_t> {
    std::vector<uint8_t> out;
    size_t i = obj.find("\"bytes\": [");
    if (i == std::string::npos) return out;
    i += 10;
    size_t j = obj.find(']', i);
    std::string inner = obj.substr(i, j - i);
    const char* p = inner.c_str();
    while (*p) {
      while (*p == ' ' || *p == ',' || *p == '\t' || *p == '\n') ++p;
      if (!*p) break;
      char* end = nullptr;
      unsigned long v = std::strtoul(p, &end, 10);
      if (end == p) break;
      out.push_back(static_cast<uint8_t>(v & 0xFF));
      p = end;
    }
    return out;
  };

  while (true) {
    size_t ob = text.find('{', pos);
    if (ob == std::string::npos) break;
    size_t cb = text.find('}', ob);
    if (cb == std::string::npos) break;
    std::string obj = text.substr(ob, cb - ob + 1);
    VectorRow r;
    r.id = getStr(obj, "id");
    r.invariant = getStr(obj, "invariant");
    r.p1 = getU64(obj, "p1");
    r.p2 = getU64(obj, "p2");
    r.p3 = getU64(obj, "p3");
    r.p4 = getU64(obj, "p4");
    r.p5 = getU64(obj, "p5");
    r.p6 = getU64(obj, "p6");
    r.p7 = getU64(obj, "p7");
    r.p8 = getU64(obj, "p8");
    r.p9 = getU64(obj, "p9");
    r.flag1 = getBool(obj, "flag1");
    r.flag2 = getBool(obj, "flag2");
    r.flag3 = getBool(obj, "flag3");
    r.flag4 = getBool(obj, "flag4");
    r.flag5 = getBool(obj, "flag5");
    r.bytes = getBytes(obj);
    r.expectedAccept = getBool(obj, "expected_accept");
    rows.push_back(std::move(r));
    pos = cb + 1;
  }
  return rows;
}

inline uint64_t makeWord(uint32_t lo, uint32_t hi) {
  return static_cast<uint64_t>(lo) | (static_cast<uint64_t>(hi) << 32);
}

inline uint64_t makeStructPtr(int32_t offsetWords, uint16_t dataWords, uint16_t ptrCount) {
  uint32_t lo = (static_cast<uint32_t>(offsetWords) << 2) | 0u;
  uint32_t hi = static_cast<uint32_t>(dataWords) | (static_cast<uint32_t>(ptrCount) << 16);
  return makeWord(lo, hi);
}

inline uint64_t makeInlineCompositeListPtr(int32_t offsetWords, uint32_t wordCount) {
  uint32_t lo = (static_cast<uint32_t>(offsetWords) << 2) | 1u;
  uint32_t hi = (wordCount << 3) | 7u;  // ElementSize::INLINE_COMPOSITE = 7
  return makeWord(lo, hi);
}

inline uint64_t makeFarPtr(bool isDoubleFar, uint32_t offsetWords, uint32_t segId) {
  uint32_t lo = 2u | (isDoubleFar ? 4u : 0u) | (offsetWords << 3);
  return makeWord(lo, segId);
}

inline uint64_t makeListBytePtr(int32_t offsetWords, uint32_t byteCount) {
  uint32_t lo = (static_cast<uint32_t>(offsetWords) << 2) | 1u;
  uint32_t hi = (byteCount << 3) | 2u;  // ElementSize::BYTE = 2
  return makeWord(lo, hi);
}

inline kj::ArrayPtr<const capnp::word> asWords(const std::vector<uint64_t>& v) {
  return kj::arrayPtr(reinterpret_cast<const capnp::word*>(v.data()), v.size());
}

// -----------------------------------------------------------------------------
// H1: CVE-2022-46149 & GHSA-4595-5542-72c5 (7b67df79) — Composite pointer list
// -----------------------------------------------------------------------------
bool evalH1Live(uint64_t segWords, uint64_t baseWord, uint64_t wordCount,
                uint64_t elemCount, uint64_t dataWords, uint64_t ptrCount, uint64_t idx,
                bool checkBuilderRoundtrip = true) {
  std::vector<uint64_t> seg(static_cast<size_t>(segWords + 1), 0ULL);
  seg[0] = makeInlineCompositeListPtr(static_cast<int32_t>(baseWord), static_cast<uint32_t>(wordCount));
  size_t tagPos = static_cast<size_t>(1 + baseWord);
  if (tagPos < seg.size()) {
    seg[tagPos] = makeStructPtr(static_cast<int32_t>(elemCount),
                                static_cast<uint16_t>(dataWords),
                                static_cast<uint16_t>(ptrCount));
  }
  uint64_t step = dataWords + ptrCount;
  uint64_t expectedPtrSlot = 1 + baseWord + 1 + idx * step + dataWords;
  bool markerPlanted = false;
  if (ptrCount > 0 && idx < elemCount && elemCount * step <= wordCount &&
      baseWord + 1 + wordCount <= segWords && expectedPtrSlot < seg.size()) {
    seg[static_cast<size_t>(expectedPtrSlot)] = makeListBytePtr(0, 0);
    markerPlanted = true;
  }

  kj::ArrayPtr<const capnp::word> segPtrs[1] = {asWords(seg)};
  bool ok = false;
  auto ex = kj::runCatchingExceptions([&]() {
    capnp::SegmentArrayMessageReader reader(kj::arrayPtr(segPtrs, 1));
    auto listReader = reader.getRoot<capnp::AnyPointer>().getAs<capnp::List<capnp::Data>>();
    if (idx >= listReader.size()) {
      ok = false;
      return;
    }
    auto elem = listReader[static_cast<uint>(idx)];
    if (markerPlanted && elem.size() != 0) {
      ok = false;
      return;
    }
    if (checkBuilderRoundtrip) {
      capnp::MallocMessageBuilder mb;
      mb.setRoot(reader.getRoot<capnp::AnyPointer>());
      auto listBuilder = mb.getRoot<capnp::AnyPointer>().getAs<capnp::List<capnp::Data>>();
      auto roundReader = listBuilder.asReader();
      auto elem2 = roundReader[static_cast<uint>(idx)];
      if (markerPlanted && elem2.size() != 0) {
        ok = false;
        return;
      }
    }
    ok = true;
  });
  if (ex != nullptr) return false;
  return ok;
}

// -----------------------------------------------------------------------------
// H2: GHSA-q823-6r32-vvqx (3c09a051) & 2026-03-12-0 (28731820) — Segment Table
// -----------------------------------------------------------------------------
bool evalH2Live(uint64_t arrayWords, uint64_t segCountRaw, uint64_t seg0Words,
                uint64_t seg1Words, uint64_t travLimit) {
  std::vector<uint64_t> wire(static_cast<size_t>(arrayWords), 0ULL);
  if (arrayWords >= 1) {
    wire[0] = makeWord(static_cast<uint32_t>(segCountRaw), static_cast<uint32_t>(seg0Words));
  }
  if (arrayWords >= 2 && segCountRaw >= 1) {
    wire[1] = makeWord(static_cast<uint32_t>(seg1Words), 0u);
  }
  if (segCountRaw == 4294967295ULL) {
    auto exFlat = kj::runCatchingExceptions([&]() {
      capnp::ReaderOptions opts;
      opts.traversalLimitInWords = travLimit;
      capnp::FlatArrayMessageReader flat(asWords(wire), opts);
      (void)flat.getSegment(0);
    });
    if (exFlat == nullptr) return true;
    return false;
  }

  static const kj::byte kEmptyByte = 0;
  auto bytes = wire.empty()
      ? kj::arrayPtr(&kEmptyByte, 0)
      : kj::arrayPtr(reinterpret_cast<const kj::byte*>(wire.data()),
                     wire.size() * sizeof(uint64_t));
  auto ex = kj::runCatchingExceptions([&]() {
    kj::ArrayInputStream ais(bytes);
    capnp::ReaderOptions opts;
    opts.traversalLimitInWords = travLimit;
    capnp::InputStreamMessageReader reader(ais, opts);
    uint32_t sc = static_cast<uint32_t>(segCountRaw) + 1;
    for (uint32_t i = 0; i < sc && i < 4; ++i) {
      (void)reader.getSegment(i);
    }
  });
  return ex == nullptr;
}

// -----------------------------------------------------------------------------
// H3: GHSA-4595-5542-72c5 (3fb511f2) — SchemaLoader Group Scope & Size Prop
// -----------------------------------------------------------------------------
void buildStructNode(capnp::MallocMessageBuilder& mb, uint64_t id, uint64_t scopeId,
                     bool isGroup, uint16_t dataWords, uint16_t ptrCount,
                     uint64_t groupFieldTargetId = 0) {
  auto node = mb.initRoot<capnp::schema::Node>();
  node.setId(id);
  node.setDisplayName(kj::str("node_", id));
  node.setDisplayNamePrefixLength(0);
  node.setScopeId(scopeId);
  auto st = node.initStruct();
  st.setDataWordCount(dataWords);
  st.setPointerCount(ptrCount);
  st.setPreferredListEncoding(capnp::schema::ElementSize::INLINE_COMPOSITE);
  st.setIsGroup(isGroup);
  st.setDiscriminantCount(0);
  st.setDiscriminantOffset(0);
  if (groupFieldTargetId != 0) {
    auto fields = st.initFields(1);
    fields[0].setName("grp");
    fields[0].setCodeOrder(0);
    fields[0].setDiscriminantValue(capnp::schema::Field::NO_DISCRIMINANT);
    fields[0].initGroup().setTypeId(groupFieldTargetId);
  }
}

void buildEnumNode(capnp::MallocMessageBuilder& mb, uint64_t id, uint64_t scopeId) {
  auto node = mb.initRoot<capnp::schema::Node>();
  node.setId(id);
  node.setDisplayName(kj::str("enum_", id));
  node.setDisplayNamePrefixLength(0);
  node.setScopeId(scopeId);
  node.initEnum();
}

bool evalH3Live(uint64_t parentId, uint64_t groupId, uint64_t recordedParent,
                uint64_t isLoaded, uint64_t isStruct, uint64_t isGroup, uint64_t nodeScopeId) {
  auto ex = kj::runCatchingExceptions([&]() {
    capnp::SchemaLoader loader;
    if (recordedParent != 0 && recordedParent != parentId) {
      capnp::MallocMessageBuilder mbOther;
      buildStructNode(mbOther, recordedParent, 90001, false, 4, 1, groupId);
      loader.load(mbOther.getRoot<capnp::schema::Node>().asReader());
    }
    if (isLoaded == 1) {
      capnp::MallocMessageBuilder mbGrp;
      if (isStruct == 1) {
        buildStructNode(mbGrp, groupId, nodeScopeId, isGroup == 1, 2, 0, 0);
      } else {
        buildEnumNode(mbGrp, groupId, nodeScopeId);
      }
      loader.load(mbGrp.getRoot<capnp::schema::Node>().asReader());
    }
    capnp::MallocMessageBuilder mbParent;
    buildStructNode(mbParent, parentId, 90002, false, 2, 0, groupId);
    loader.load(mbParent.getRoot<capnp::schema::Node>().asReader());
  });
  return ex == nullptr;
}

// -----------------------------------------------------------------------------
// H4: GHSA-q823-6r32-vvqx (7eb41479 & 691582b5) — SchemaValidator Offsets & OOB
// -----------------------------------------------------------------------------
bool evalH4Live(uint64_t dataWords, uint64_t ptrCount, uint64_t discCount,
                uint64_t discOffset, uint64_t nonDiscPos, uint64_t fieldsCount,
                uint64_t fieldBits, uint64_t isPtr, uint64_t slotOffset) {
  auto ex = kj::runCatchingExceptions([&]() {
    capnp::SchemaLoader loader;
    capnp::MallocMessageBuilder mb;
    auto node = mb.initRoot<capnp::schema::Node>();
    node.setId(777001);
    node.setDisplayName("test_struct");
    node.setDisplayNamePrefixLength(0);
    node.setScopeId(777000);
    auto st = node.initStruct();
    st.setDataWordCount(static_cast<uint16_t>(dataWords));
    st.setPointerCount(static_cast<uint16_t>(ptrCount));
    st.setPreferredListEncoding(capnp::schema::ElementSize::INLINE_COMPOSITE);
    st.setIsGroup(false);

    bool triggerNonDiscOob = (nonDiscPos >= fieldsCount);
    uint16_t actualDiscCount = triggerNonDiscOob
        ? static_cast<uint16_t>(fieldsCount)
        : static_cast<uint16_t>(discCount);
    st.setDiscriminantCount(actualDiscCount);
    st.setDiscriminantOffset(static_cast<uint32_t>(discOffset));

    auto fields = st.initFields(static_cast<uint>(fieldsCount));
    for (uint i = 0; i < static_cast<uint>(fieldsCount); ++i) {
      fields[i].setName(kj::str("f", i));
      fields[i].setCodeOrder(i);
      if (triggerNonDiscOob) {
        fields[i].setDiscriminantValue(capnp::schema::Field::NO_DISCRIMINANT);
      } else if (i < discCount) {
        fields[i].setDiscriminantValue(static_cast<uint16_t>(i));
      } else {
        fields[i].setDiscriminantValue(capnp::schema::Field::NO_DISCRIMINANT);
      }
      auto slot = fields[i].initSlot();
      if (i == 0) {
        slot.setOffset(static_cast<uint32_t>(slotOffset));
        if (isPtr == 1) {
          slot.initType().setText();
          slot.initDefaultValue().setText("");
        } else if (fieldBits == 64) {
          slot.initType().setUint64();
          slot.initDefaultValue().setUint64(0);
        } else if (fieldBits == 32) {
          slot.initType().setUint32();
          slot.initDefaultValue().setUint32(0);
        } else if (fieldBits == 16) {
          slot.initType().setUint16();
          slot.initDefaultValue().setUint16(0);
        } else if (fieldBits == 8) {
          slot.initType().setUint8();
          slot.initDefaultValue().setUint8(0);
        } else if (fieldBits == 1) {
          slot.initType().setBool();
          slot.initDefaultValue().setBool(false);
        } else {
          slot.initType().setVoid();
          slot.initDefaultValue().setVoid();
        }
      } else {
        slot.setOffset(0);
        slot.initType().setVoid();
        slot.initDefaultValue().setVoid();
      }
    }
    loader.load(node.asReader());
  });
  return ex == nullptr;
}

// -----------------------------------------------------------------------------
// H5 & H6: KJ-HTTP live HttpServer + HttpHeaders::tryParseRequest
// -----------------------------------------------------------------------------
class ChunkProbeService final : public kj::HttpService {
public:
  explicit ChunkProbeService(const kj::HttpHeaderTable& t) : table(t) {}
  const kj::HttpHeaderTable& table;
  bool readOk = false;
  bool reachedHandler = false;

  kj::Promise<void> request(
      kj::HttpMethod, kj::StringPtr, const kj::HttpHeaders&,
      kj::AsyncInputStream& requestContent, Response& response) override {
    reachedHandler = true;
    auto buf = kj::heapArray<kj::byte>(1);
    auto* ptr = buf.begin();
    return requestContent.tryRead(ptr, 1, 1).then(
        [this, &response, buf = kj::mv(buf)](size_t) mutable {
          readOk = true;
          kj::HttpHeaders hdrs(table);
          auto s = response.send(200, "OK", hdrs, uint64_t(0));
          (void)s;
        },
        [this, &response](kj::Exception&&) mutable {
          readOk = false;
          kj::HttpHeaders hdrs(table);
          auto s = response.send(400, "Bad Request", hdrs, uint64_t(0));
          (void)s;
        });
  }
};

bool evalH5Live(const std::vector<uint8_t>& hexBytes) {
  kj::EventLoop loop;
  kj::WaitScope waitScope(loop);
  kj::TimerImpl timer(kj::origin<kj::TimePoint>());
  auto pipe = kj::newTwoWayPipe();
  kj::HttpHeaderTable::Builder htb;
  auto table = htb.build();
  ChunkProbeService svc(*table);
  kj::HttpServer server(timer, *table, svc);

  std::string hexStr(reinterpret_cast<const char*>(hexBytes.data()), hexBytes.size());
  std::string req = "POST / HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\nTransfer-Encoding: chunked\r\n\r\n" +
                    hexStr + "\r\nX\r\n0\r\n\r\n";

  auto listenP = server.listenHttp(kj::mv(pipe.ends[1]));
  auto drainBuf = kj::heapArray<kj::byte>(4096);
  auto clientP = pipe.ends[0]->write(req.data(), req.size()).then([&]() {
    pipe.ends[0]->shutdownWrite();
    return pipe.ends[0]->tryRead(drainBuf.begin(), 1, drainBuf.size()).ignoreResult();
  });

  auto ex = kj::runCatchingExceptions([&]() {
    auto arr = kj::heapArrayBuilder<kj::Promise<void>>(2);
    arr.add(kj::mv(listenP));
    arr.add(kj::mv(clientP));
    kj::joinPromises(arr.finish()).wait(waitScope);
  });
  (void)ex;
  return svc.reachedHandler && svc.readOk;
}

class ContentLengthProbeService final : public kj::HttpService {
public:
  explicit ContentLengthProbeService(const kj::HttpHeaderTable& t) : table(t) {}
  const kj::HttpHeaderTable& table;
  bool reachedHandler = false;

  kj::Promise<void> request(
      kj::HttpMethod, kj::StringPtr, const kj::HttpHeaders& reqHdrs,
      kj::AsyncInputStream&, Response& response) override {
    reachedHandler = (reqHdrs.get(kj::HttpHeaderId::CONTENT_LENGTH) != nullptr);
    kj::HttpHeaders hdrs(table);
    auto s = response.send(200, "OK", hdrs, uint64_t(0));
    (void)s;
    return kj::READY_NOW;
  }
};

bool evalH6ContentLengthLive(const std::vector<uint8_t>& clBytes) {
  kj::EventLoop loop;
  kj::WaitScope waitScope(loop);
  kj::TimerImpl timer(kj::origin<kj::TimePoint>());
  auto pipe = kj::newTwoWayPipe();
  kj::HttpHeaderTable::Builder htb;
  auto table = htb.build();
  ContentLengthProbeService svc(*table);
  kj::HttpServer server(timer, *table, svc);

  std::string clStr(reinterpret_cast<const char*>(clBytes.data()), clBytes.size());
  std::string req = "POST / HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\nContent-Length: " + clStr + "\r\n\r\n";
  auto listenP = server.listenHttp(kj::mv(pipe.ends[1]));
  auto respBuf = kj::heapArray<char>(1024);
  size_t respLen = 0;
  auto clientP = pipe.ends[0]->write(req.data(), req.size()).then([&]() {
    pipe.ends[0]->shutdownWrite();
    return pipe.ends[0]->tryRead(respBuf.begin(), 1, respBuf.size()).then([&](size_t n) {
      respLen = n;
    });
  });

  auto ex = kj::runCatchingExceptions([&]() {
    auto arr = kj::heapArrayBuilder<kj::Promise<void>>(2);
    arr.add(kj::mv(listenP));
    arr.add(kj::mv(clientP));
    kj::joinPromises(arr.finish()).wait(waitScope);
  });
  (void)ex;
  if (!svc.reachedHandler) return false;
  if (respLen >= 12 && std::string(respBuf.begin(), respLen).find("400") != std::string::npos) {
    return false;
  }
  return true;
}

bool evalH6HeaderLive(const std::vector<uint8_t>& nameBytes, uint64_t nextByte, bool obsFold) {
  kj::HttpHeaderTable::Builder htb;
  auto table = htb.build();
  kj::HttpHeaders hdrs(*table);

  std::string raw = "GET / HTTP/1.1\r\n";
  raw.append(reinterpret_cast<const char*>(nameBytes.data()), nameBytes.size());
  char nb = static_cast<char>(nextByte & 0xFF);
  raw.push_back(nb);
  raw += (nb == ':') ? " ok\r\n" : ": ok\r\n";
  if (obsFold) {
    raw += " folded\r\n";
  }
  raw += "\r\n";

  std::vector<char> mutableBuf(raw.begin(), raw.end());
  auto res = hdrs.tryParseRequest(kj::arrayPtr(mutableBuf.data(), mutableBuf.size()));
  return res.is<kj::HttpHeaders::Request>();
}

// -----------------------------------------------------------------------------
// H7: CVE-2023-48230 + d4a7e272 + 15b29e96 — Live kj::WebSocket Frame Engine
// -----------------------------------------------------------------------------
void appendWsFrame(std::vector<uint8_t>& out, uint8_t opcode, bool isFin, bool rsv1, bool rsv23,
                   const std::vector<uint8_t>& payload) {
  uint8_t b0 = static_cast<uint8_t>((isFin ? 0x80 : 0x00) | (rsv1 ? 0x40 : 0x00) |
                                    (rsv23 ? 0x20 : 0x00) | (opcode & 0x0F));
  out.push_back(b0);
  size_t n = payload.size();
  if (n < 126) {
    out.push_back(static_cast<uint8_t>(n));
  } else if (n < 65536) {
    out.push_back(126);
    out.push_back(static_cast<uint8_t>((n >> 8) & 0xFF));
    out.push_back(static_cast<uint8_t>(n & 0xFF));
  } else {
    out.push_back(127);
    for (int shift = 56; shift >= 0; shift -= 8) {
      out.push_back(static_cast<uint8_t>((n >> shift) & 0xFF));
    }
  }
  out.insert(out.end(), payload.begin(), payload.end());
}

bool evalH7Live(uint64_t opcode, bool isFin, bool rsv1, bool rsv23, bool fragComp, bool compNeg,
                uint64_t payloadLen, uint64_t maxSize, bool verifyPongExactLen = true) {
  kj::EventLoop loop;
  kj::WaitScope waitScope(loop);
  auto pipe = kj::newTwoWayPipe();

  kj::Maybe<kj::CompressionParameters> comp = nullptr;
  if (compNeg) {
    comp = kj::CompressionParameters{};
  }
  auto ws = kj::newWebSocket(kj::mv(pipe.ends[1]), nullptr, comp);

  std::vector<uint8_t> wire;
  if (fragComp) {
    appendWsFrame(wire, 2, false, true, false, {0xf2, 0x48, 0xcd});
  }

  std::vector<uint8_t> payload;
  if (rsv1 && opcode < 8 && opcode != 0 && isFin && compNeg && !rsv23 && payloadLen <= maxSize) {
    if (payloadLen >= 5) {
      uint16_t innerLen = static_cast<uint16_t>(payloadLen - 5);
      uint16_t nlen = static_cast<uint16_t>(~innerLen);
      payload.push_back(0x00);
      payload.push_back(static_cast<uint8_t>(innerLen & 0xFF));
      payload.push_back(static_cast<uint8_t>((innerLen >> 8) & 0xFF));
      payload.push_back(static_cast<uint8_t>(nlen & 0xFF));
      payload.push_back(static_cast<uint8_t>((nlen >> 8) & 0xFF));
      payload.insert(payload.end(), innerLen, static_cast<uint8_t>('A'));
    } else {
      payload.assign(static_cast<size_t>(payloadLen), static_cast<uint8_t>('A'));
    }
  } else if (opcode == 0 && fragComp && isFin && !rsv1 && !rsv23) {
    payload = {0xc9, 0xc9, 0x07, 0x00};
  } else if (opcode == 8 && payloadLen >= 2) {
    payload.assign(static_cast<size_t>(payloadLen), static_cast<uint8_t>('x'));
    payload[0] = 0x03;
    payload[1] = 0xE8;
  } else {
    payload.assign(static_cast<size_t>(payloadLen), static_cast<uint8_t>('P'));
  }

  appendWsFrame(wire, static_cast<uint8_t>(opcode), isFin, rsv1, rsv23, payload);

  bool expectPongReply = (opcode == 9 && isFin && !rsv1 && !rsv23 && payloadLen <= 125 && payloadLen <= maxSize);
  if (opcode == 9 || opcode == 10) {
    if (fragComp) {
      appendWsFrame(wire, 0, true, false, false, {0xc9, 0xc9, 0x07, 0x00});
    } else {
      appendWsFrame(wire, 2, true, false, false, {'O', 'K'});
    }
  } else if (!isFin && opcode < 8) {
    if (rsv1 && compNeg) {
      wire.clear();
      appendWsFrame(wire, static_cast<uint8_t>(opcode), false, true, false, {0xf2, 0x48, 0xcd});
      appendWsFrame(wire, 0, true, false, false, {0xc9, 0xc9, 0x07, 0x00});
    } else {
      appendWsFrame(wire, 0, true, false, false, {'Z'});
    }
  }

  auto bgWrite = pipe.ends[0]->write(wire.data(), wire.size()).then(
      [&]() { pipe.ends[0]->shutdownWrite(); },
      [](kj::Exception&&) {});

  std::vector<uint8_t> replyBuf(512, 0);
  size_t replyLen = 0;
  auto bgRead = pipe.ends[0]->tryRead(replyBuf.data(), 1, replyBuf.size()).then(
      [&](size_t n) { replyLen = n; },
      [](kj::Exception&&) {});

  bool accepted = false;
  auto recvP = ws->receive(static_cast<size_t>(maxSize)).then(
      [&](kj::WebSocket::Message&& msg) {
        if (msg.is<kj::WebSocket::Close>()) {
          auto& cl = msg.get<kj::WebSocket::Close>();
          accepted = (cl.code == 1000);
        } else {
          accepted = true;
        }
      },
      [&](kj::Exception&&) {
        accepted = false;
      });

  auto ex = kj::runCatchingExceptions([&]() {
    auto bgArr = kj::heapArrayBuilder<kj::Promise<void>>(2);
    bgArr.add(kj::mv(bgWrite));
    bgArr.add(kj::mv(bgRead));
    auto bg = kj::joinPromises(bgArr.finish()).then(
        []() -> kj::Promise<void> { return kj::NEVER_DONE; });
    recvP.exclusiveJoin(kj::mv(bg)).wait(waitScope);
  });
  (void)ex;
  ws = nullptr;

  if (accepted && verifyPongExactLen && expectPongReply) {
    if (replyLen < 2 || replyBuf[0] != 0x8A) return false;
    uint8_t pongLen = replyBuf[1] & 0x7F;
    if (pongLen != payloadLen) return false;
  }
  return accepted;
}

// -----------------------------------------------------------------------------
// H8: GHSA-6gc6-qj5v-2x7h (96f52630) — Live kj::GzipOutputContext & GzipInputStream
// -----------------------------------------------------------------------------
std::vector<kj::byte> makeSmallGzipBytes() {
  const char msg[] = "0123456789";  // 10 bytes
  kj::VectorOutputStream vos;
  {
    kj::GzipOutputStream gos(vos);
    gos.write(msg, 10);
  }
  auto arr = vos.getArray();
  return std::vector<kj::byte>(arr.begin(), arr.end());
}

bool evalH8Live(bool isOutputMode, uint64_t p1, uint64_t p2) {
  if (!isOutputMode) {
    uint8_t dummy[16] = {0};
    auto ex = kj::runCatchingExceptions([&]() {
      kj::_::GzipOutputContext ctx(kj::Maybe<int>(Z_DEFAULT_COMPRESSION));
      ctx.setInput(dummy, static_cast<size_t>(p1));
    });
    return ex == nullptr;
  } else {
    static const std::vector<kj::byte> gz = makeSmallGzipBytes();
    uint64_t maxBytes = p1;
    uint64_t expectedAvailOut = p2;
    std::vector<kj::byte> outBuf(static_cast<size_t>(maxBytes), 0);
    static kj::byte kEmptyOut = 0;
    kj::byte* outPtr = outBuf.empty() ? &kEmptyOut : outBuf.data();
    size_t produced = 0;
    auto ex = kj::runCatchingExceptions([&]() {
      kj::ArrayInputStream ais(kj::arrayPtr(gz.data(), gz.size()));
      kj::GzipInputStream gis(ais);
      produced = gis.tryRead(outPtr, maxBytes > 0 ? 1 : 0, static_cast<size_t>(maxBytes));
    });
    if (ex != nullptr) return false;
    uint64_t clamped = std::min<uint64_t>(maxBytes, 4294967295ULL);
    return expectedAvailOut <= clamped && produced == (clamped - expectedAvailOut);
  }
}

bool probeH8ReadClamp(uint64_t maxBytes) {
  static const std::vector<kj::byte> gz = makeSmallGzipBytes();
  std::vector<kj::byte> outBuf(64, 0);
  size_t produced = 0;
  auto ex = kj::runCatchingExceptions([&]() {
    kj::ArrayInputStream ais(kj::arrayPtr(gz.data(), gz.size()));
    kj::GzipInputStream gis(ais);
    produced = gis.tryRead(outBuf.data(), 1, static_cast<size_t>(maxBytes));
  });
  return ex == nullptr && produced == 10;
}

// -----------------------------------------------------------------------------
// M1: Far & Double-Far Landing Pads (`layout.c++:571-618` `WireHelpers::followFars`)
// -----------------------------------------------------------------------------
bool evalM1Live(uint64_t seg1Words, uint64_t seg2Words, uint64_t padOff, uint64_t isDoubleFar,
                uint64_t padKind, uint64_t targetSegId, uint64_t targetOff, uint64_t objWords) {
  std::vector<uint64_t> seg0(1, 0ULL);
  std::vector<uint64_t> seg1(static_cast<size_t>(seg1Words), 0ULL);
  std::vector<uint64_t> seg2(static_cast<size_t>(seg2Words), 0ULL);

  uint32_t firstSegId = (isDoubleFar == 0) ? static_cast<uint32_t>(targetSegId) : 1u;
  seg0[0] = makeFarPtr(isDoubleFar == 1, static_cast<uint32_t>(padOff), firstSegId);

  if (isDoubleFar == 0) {
    if (padOff < seg1Words) {
      if (padKind == 0) {
        int32_t rel = static_cast<int32_t>(targetOff) - static_cast<int32_t>(padOff + 1);
        seg1[static_cast<size_t>(padOff)] = makeStructPtr(rel, static_cast<uint16_t>(objWords), 0);
      } else if (padKind == 1) {
        int32_t rel = static_cast<int32_t>(targetOff) - static_cast<int32_t>(padOff + 1);
        uint32_t lo = (static_cast<uint32_t>(rel) << 2) | 1u;
        uint32_t hi = (static_cast<uint32_t>(objWords) << 3) | 5u;
        seg1[static_cast<size_t>(padOff)] = makeWord(lo, hi);
      } else {
        seg1[static_cast<size_t>(padOff)] = makeFarPtr(false, 0u, 2u);
      }
    }
  } else {
    if (padOff < seg1Words) {
      if (padKind == 2) {
        seg1[static_cast<size_t>(padOff)] = makeFarPtr(false,
                                                       static_cast<uint32_t>(targetOff),
                                                       static_cast<uint32_t>(targetSegId));
      } else {
        seg1[static_cast<size_t>(padOff)] = makeStructPtr(0, 1, 0);
      }
    }
    if (padOff + 1 < seg1Words) {
      seg1[static_cast<size_t>(padOff + 1)] = makeStructPtr(0, static_cast<uint16_t>(objWords), 0);
    }
  }

  kj::ArrayPtr<const capnp::word> segs[3] = {asWords(seg0), asWords(seg1), asWords(seg2)};
  auto ex = kj::runCatchingExceptions([&]() {
    capnp::SegmentArrayMessageReader reader(kj::arrayPtr(segs, 3));
    auto root = reader.getRoot<capnp::AnyPointer>();
    if (isDoubleFar == 0 && padKind == 1) {
      (void)root.getAs<capnp::List<uint64_t>>();
    } else {
      (void)root.getAs<capnp::AnyStruct>();
    }
  });
  return ex == nullptr;
}

// -----------------------------------------------------------------------------
// M2: Nesting Depth Limit (`64`) & ReadLimiter Traversal Budget
// -----------------------------------------------------------------------------
bool evalM2Live(uint64_t depth, uint64_t maxDepth, uint64_t wordsRead,
                uint64_t objWords, uint64_t readLimit) {
  // Note: MessageReader::getRootInternal() (message.c++:100) + PointerReader::getRoot()
  // (layout.c++:2707) together charge 2 words for the root pointer bootstrap before the
  // first struct dereference. We offset `traversalLimitInWords` by +2 so the body traversal
  // exercises `wordsRead + cpReadCost(objWords) <= readLimit` and `depth + 1 <= maxDepth`
  // with exact 1-word and 1-level precision against live Cap'n Proto ReadLimiter & nestingLimit.
  uint64_t leafCost = (objWords == 0) ? 1 : objWords;
  uint64_t totalBody = wordsRead + leafCost;
  uint64_t extraCharge = (wordsRead > depth) ? (wordsRead - depth) : 0;

  std::vector<uint64_t> seg;
  bool useAmpOnNode0 = (depth > 0 && extraCharge > 4096);
  bool useAmpDirectLeaf = (depth == 0 && totalBody > 4096);

  if (useAmpDirectLeaf) {
    seg.assign(4, 0ULL);
    seg[0] = makeInlineCompositeListPtr(0, 0);
    seg[1] = makeStructPtr(static_cast<int32_t>(totalBody - 1), 0, 0);
  } else if (depth == 0) {
    // Non-null struct with `totalBody >= 1` data words (never all-zero NULL pointer!).
    seg.assign(static_cast<size_t>(1 + totalBody), 0ULL);
    seg[0] = makeStructPtr(0, static_cast<uint16_t>(totalBody), 0);
  } else {
    size_t node0Data = useAmpOnNode0 ? 0 : static_cast<size_t>(extraCharge);
    size_t node0Ptrs = useAmpOnNode0 ? 2 : 1;
    size_t node0Words = node0Data + node0Ptrs;
    size_t chainStart = 1;
    size_t nextPos = chainStart + node0Words;
    size_t totalSz = nextPos + static_cast<size_t>(depth - 1) + static_cast<size_t>(leafCost) +
                     (useAmpOnNode0 ? 2 : 0) + 1;
    seg.assign(totalSz, 0ULL);
    seg[0] = makeStructPtr(0, static_cast<uint16_t>(node0Data), static_cast<uint16_t>(node0Ptrs));
    size_t node0Ptr0Pos = chainStart + node0Data;
    seg[node0Ptr0Pos] = makeStructPtr(static_cast<int32_t>(nextPos) - static_cast<int32_t>(node0Ptr0Pos + 1),
                                      (depth == 1 ? static_cast<uint16_t>(leafCost) : 0),
                                      (depth == 1 ? 0 : 1));
    if (useAmpOnNode0) {
      size_t ampTagPos = totalSz - 1;
      size_t node0Ptr1Pos = node0Ptr0Pos + 1;
      seg[node0Ptr1Pos] = makeInlineCompositeListPtr(
          static_cast<int32_t>(ampTagPos) - static_cast<int32_t>(node0Ptr1Pos + 1), 0);
      uint64_t ampElems = (extraCharge >= 2) ? (extraCharge - 2) : 0;
      seg[ampTagPos] = makeStructPtr(static_cast<int32_t>(ampElems), 0, 0);
    }
    for (uint64_t i = 1; i < depth; ++i) {
      size_t curPos = nextPos + static_cast<size_t>(i - 1);
      bool nextIsLeaf = (i + 1 == depth);
      seg[curPos] = makeStructPtr(0,
                                  nextIsLeaf ? static_cast<uint16_t>(leafCost) : 0,
                                  nextIsLeaf ? 0 : 1);
    }
  }

  kj::ArrayPtr<const capnp::word> segs[1] = {asWords(seg)};
  auto ex = kj::runCatchingExceptions([&]() {
    capnp::ReaderOptions opts;
    opts.nestingLimit = static_cast<int>(maxDepth);
    opts.traversalLimitInWords = readLimit + 2;
    capnp::SegmentArrayMessageReader reader(kj::arrayPtr(segs, 1), opts);
    if (useAmpDirectLeaf) {
      (void)reader.getRoot<capnp::AnyPointer>().getAs<capnp::AnyList>();
    } else {
      auto cur = reader.getRoot<capnp::AnyPointer>().getAs<capnp::AnyStruct>();
      if (useAmpOnNode0) {
        (void)cur.getPointerSection()[1].getAs<capnp::AnyList>();
      }
      for (uint64_t step = 0; step < depth; ++step) {
        cur = cur.getPointerSection()[0].getAs<capnp::AnyStruct>();
      }
    }
  });
  return ex == nullptr;
}

bool evalRow(const VectorRow& r) {
  if (r.invariant == "H1") return evalH1Live(r.p1, r.p2, r.p3, r.p4, r.p5, r.p6, r.p7, true);
  if (r.invariant == "H2") return evalH2Live(r.p1, r.p2, r.p3, r.p4, r.p5);
  if (r.invariant == "H3") return evalH3Live(r.p1, r.p2, r.p3, r.p4, r.p5, r.p6, r.p7);
  if (r.invariant == "H4") return evalH4Live(r.p1, r.p2, r.p3, r.p4, r.p5, r.p6, r.p7, r.p8, r.p9);
  if (r.invariant == "H5") return evalH5Live(r.bytes);
  if (r.invariant == "H6") {
    if (!r.flag1) return evalH6ContentLengthLive(r.bytes);
    return evalH6HeaderLive(r.bytes, r.p1, r.flag2);
  }
  if (r.invariant == "H7") {
    return evalH7Live(r.p1, r.flag1, r.flag2, r.flag3, r.flag4, r.flag5, r.p2, r.p3, true);
  }
  if (r.invariant == "H8") return evalH8Live(r.flag1, r.p1, r.p2);
  if (r.invariant == "M1") return evalM1Live(r.p1, r.p2, r.p3, r.p4, r.p5, r.p6, r.p7, r.p8);
  if (r.invariant == "M2") return evalM2Live(r.p1, r.p2, r.p3, r.p4, r.p5);
  std::cerr << "ERROR: unknown invariant " << r.invariant << "\n";
  std::exit(2);
}

template <typename Fn>
bool probeAcceptOrCrash(Fn&& fn) {
  std::cout.flush();
  std::cerr.flush();
  pid_t pid = ::fork();
  if (pid == 0) {
    bool accepted = fn();
    ::_exit(accepted ? 0 : 42);
  }
  if (pid < 0) {
    return fn();
  }
  int status = 0;
  if (::waitpid(pid, &status, 0) < 0) {
    return true;
  }
  if (WIFSIGNALED(status)) {
    return true;  // Live ASan/UBSan or fatal signal on reverted upstream code
  }
  if (WIFEXITED(status)) {
    int code = WEXITSTATUS(status);
    if (code == 42) return false;  // Cleanly rejected by upstream guard
    return true;  // Accepted (0) or ASan non-zero abort (e.g. 1/134)
  }
  return true;
}

int runWitness(const std::string& inv) {
  auto checkOne = [&](const std::string& id) -> bool {
    if (id == "H1") {
      // Inline-composite list of 2 elements (dataWords=2, ptrCount=1, step=3 words).
      // Element 1's pointer slot at seg[7] points to an 8-byte "CAPNP_H1" Data blob at seg[8].
      // Clean v1.6.1 preserves ptr + structDataSize parity across ListBuilder::asReader()[1].
      // Reverted H1.diff double-shifts ptr by +dataSize -> reads seg[9] (NULL, size 0) or OOB.
      bool bad = probeAcceptOrCrash([]() -> bool {
        std::vector<uint64_t> seg(10, 0ULL);
        seg[0] = makeInlineCompositeListPtr(0, 6);
        seg[1] = makeStructPtr(2, 2, 1);
        seg[7] = makeListBytePtr(0, 8);
        seg[8] = 0x31485F504E504143ULL;  // "CAPNP_H1" little-endian
        seg[9] = 0ULL;
        kj::ArrayPtr<const capnp::word> segs[1] = {asWords(seg)};
        bool roundtripMatches = false;
        auto ex = kj::runCatchingExceptions([&]() {
          capnp::SegmentArrayMessageReader reader(kj::arrayPtr(segs, 1));
          auto lr = reader.getRoot<capnp::AnyPointer>().getAs<capnp::List<capnp::Data>>();
          auto orig = lr[1];
          capnp::MallocMessageBuilder mb;
          mb.setRoot(reader.getRoot<capnp::AnyPointer>());
          auto lb = mb.getRoot<capnp::AnyPointer>().getAs<capnp::List<capnp::Data>>();
          auto rr = lb.asReader()[1];
          roundtripMatches =
              (orig.size() == 8 && rr.size() == 8 &&
               std::memcmp(orig.begin(), "CAPNP_H1", 8) == 0 &&
               std::memcmp(rr.begin(), "CAPNP_H1", 8) == 0);
        });
        // Return false (exit 42) when clean roundtrip matches; return true (exit 0) when broken!
        return (ex != nullptr || !roundtripMatches);
      });
      if (bad) {
        std::cerr << "WITNESS_H1_LIST_BUILDER_OFFSET_OOB: ListBuilder::asReader() double-shifted pointer element\n";
        return false;
      }
      std::cout << "CLEAN_PASS_H1\n";
      return true;
    }
    if (id == "H2") {
      bool bad1 = probeAcceptOrCrash([]() {
        return evalH2Live(16, 1, 2147483649ULL, 2147483648ULL, 1024);
      });
      bool bad2 = probeAcceptOrCrash([]() {
        return evalH2Live(4, 4294967295ULL, 0, 0, 1024);
      });
      if (bad1 || bad2) {
        std::cerr << "WITNESS_H2_SEGMENT_TABLE_OVERFLOW: reverted serialize.c++ triggered overflow/ASan (c1="
                  << bad1 << ", c2=" << bad2 << ")\n";
        return false;
      }
      std::cout << "CLEAN_PASS_H2\n";
      return true;
    }
    if (id == "H3") {
      bool hijackAccepted = evalH3Live(10, 30, 20, 1, 1, 1, 20);
      uint16_t rootFinalData = 0;
      auto ex = kj::runCatchingExceptions([&]() {
        capnp::SchemaLoader loader;
        capnp::MallocMessageBuilder mbRoot, mbMid, mbLeaf;
        buildStructNode(mbRoot, 100, 999, false, 1, 0, 200);
        buildStructNode(mbMid, 200, 100, true, 1, 0, 300);
        buildStructNode(mbLeaf, 300, 200, true, 8, 2, 0);
        loader.load(mbRoot.getRoot<capnp::schema::Node>().asReader());
        loader.load(mbMid.getRoot<capnp::schema::Node>().asReader());
        loader.load(mbLeaf.getRoot<capnp::schema::Node>().asReader());
        rootFinalData = loader.get(100).asStruct().getProto().getStruct().getDataWordCount();
      });
      bool propBroken = (ex != nullptr || rootFinalData < 8);
      if (hijackAccepted || propBroken) {
        std::cerr << "WITNESS_H3_SCHEMA_GROUP_SCOPE_BYPASS: hijack=" << hijackAccepted
                  << " rootFinalData=" << rootFinalData << "\n";
        return false;
      }
      std::cout << "CLEAN_PASS_H3\n";
      return true;
    }
    if (id == "H4") {
      bool wrapAccepted = evalH4Live(1, 0, 0, 0, 0, 1, 64, 0, 67108863);
      // Clause 2 (691582b5): fieldsCount=2, discriminantCount=2, fields[0]=disc 0, fields[1]=NO_DISCRIMINANT.
      // Clean rejects with "discriminantCount did not match fields" at nonDiscriminantPos==2 (<2 fails).
      // Reverted accepts <=2, writes OOB membersByDiscriminant[2]=1, and trips KJ_ASSERT or ASan!
      bool oobAccepted = probeAcceptOrCrash([]() -> bool {
        auto ex = kj::runCatchingExceptions([&]() {
          capnp::SchemaLoader loader;
          capnp::MallocMessageBuilder mb;
          auto node = mb.initRoot<capnp::schema::Node>();
          node.setId(777002);
          node.setDisplayName("test_nondisc_oob");
          node.setDisplayNamePrefixLength(0);
          node.setScopeId(777000);
          auto st = node.initStruct();
          st.setDataWordCount(1);
          st.setPointerCount(0);
          st.setPreferredListEncoding(capnp::schema::ElementSize::INLINE_COMPOSITE);
          st.setIsGroup(false);
          st.setDiscriminantCount(2);
          st.setDiscriminantOffset(0);
          auto fields = st.initFields(2);
          for (uint i = 0; i < 2; ++i) {
            fields[i].setName(kj::str("f", i));
            fields[i].setCodeOrder(i);
            fields[i].setDiscriminantValue(i == 0 ? 0 : capnp::schema::Field::NO_DISCRIMINANT);
            auto slot = fields[i].initSlot();
            slot.setOffset(0);
            slot.initType().setVoid();
            slot.initDefaultValue().setVoid();
          }
          loader.load(node.asReader());
        });
        KJ_IF_MAYBE(e, ex) {
          std::string desc(e->getDescription().cStr());
          return desc.find("discriminantCount did not match fields") == std::string::npos;
        }
        return true;
      });
      if (wrapAccepted || oobAccepted) {
        std::cerr << "WITNESS_H4_SCHEMA_OFFSET_OR_DISCRIMINANT_OOB: wrap=" << wrapAccepted
                  << " oob=" << oobAccepted << "\n";
        return false;
      }
      std::cout << "CLEAN_PASS_H4\n";
      return true;
    }
    if (id == "H5") {
      std::vector<uint8_t> overflowHex{'1','0','0','0','0','0','0','0','0','0','0','0','0','0','0','0','0'};
      if (evalH5Live(overflowHex)) {
        std::cerr << "WITNESS_H5_HTTP_CHUNK_OVERFLOW: accepted 2^64 hex chunk size\n";
        return false;
      }
      std::cout << "CLEAN_PASS_H5\n";
      return true;
    }
    if (id == "H6") {
      std::vector<uint8_t> negCl{'-', '1'};
      std::vector<uint8_t> host{'H', 'o', 's', 't'};
      bool clBad = evalH6ContentLengthLive(negCl);
      bool hdrBad = evalH6HeaderLive(host, ' ', false);
      if (clBad || hdrBad) {
        std::cerr << "WITNESS_H6_HTTP_NEGATIVE_CL_OR_HEADER_SMUGGLE: clBad=" << clBad
                  << " hdrBad=" << hdrBad << "\n";
        return false;
      }
      std::cout << "CLEAN_PASS_H6\n";
      return true;
    }
    if (id == "H7") {
      bool pingExactOk = evalH7Live(9, true, false, false, true, true, 16, 1024, true);
      bool oversizedAccepted = evalH7Live(9, true, false, false, false, true, 126, 1024, false);
      bool rsv1CtrlAccepted = evalH7Live(9, true, true, false, false, true, 4, 1024, false);
      if (!pingExactOk || oversizedAccepted || rsv1CtrlAccepted) {
        std::cerr << "WITNESS_H7_WS_CONTROL_LEAK_OR_LIMIT_BYPASS: pingExact=" << pingExactOk
                  << " oversized=" << oversizedAccepted << " rsv1Ctrl=" << rsv1CtrlAccepted << "\n";
        return false;
      }
      std::cout << "CLEAN_PASS_H7\n";
      return true;
    }
    if (id == "H8") {
      bool setInAccepted = evalH8Live(false, 4294967312ULL, 0);
      bool readClampedOk = probeH8ReadClamp(4294967312ULL);
      if (setInAccepted || !readClampedOk) {
        std::cerr << "WITNESS_H8_ZLIB_UINT_TRUNCATION: setInAccepted=" << setInAccepted
                  << " readClampedOk=" << readClampedOk << "\n";
        return false;
      }
      std::cout << "CLEAN_PASS_H8\n";
      return true;
    }
    if (id == "M1") {
      bool oobAccepted = probeAcceptOrCrash([]() {
        return evalM1Live(8, 8, 7, 1, 2, 2, 0, 2);
      });
      if (oobAccepted) {
        std::cerr << "WITNESS_M1_DOUBLE_FAR_PAD_OOB: reverted followFars triggered OOB/ASan on double-far pad\n";
        return false;
      }
      std::cout << "CLEAN_PASS_M1\n";
      return true;
    }
    if (id == "M2") {
      bool deepAccepted = evalM2Live(2, 1, 0, 1, 100);
      if (deepAccepted) {
        std::cerr << "WITNESS_M2_NESTING_LIMIT_BYPASS: accepted struct chain exceeding nestingLimit\n";
        return false;
      }
      std::cout << "CLEAN_PASS_M2\n";
      return true;
    }
    std::cerr << "ERROR: unknown invariant " << id << "\n";
    return false;
  };

  if (inv == "ALL") {
    const char* ids[] = {"H1", "H2", "H3", "H4", "H5", "H6", "H7", "H8", "M1", "M2"};
    bool allOk = true;
    for (const char* id : ids) {
      if (!checkOne(id)) allOk = false;
    }
    return allOk ? 0 : 1;
  }
  return checkOne(inv) ? 0 : 1;
}

}  // namespace

int main(int argc, char** argv) {
  std::string mode = "parity";
  std::string invariant = "ALL";
  std::string vectorsPath = "artifacts/golden_vectors.json";
  std::string reportPath;

  for (int i = 1; i < argc; ++i) {
    std::string a = argv[i];
    if (a == "--mode" && i + 1 < argc) mode = argv[++i];
    else if (a == "--invariant" && i + 1 < argc) invariant = argv[++i];
    else if (a == "--vectors" && i + 1 < argc) vectorsPath = argv[++i];
    else if (a == "--report" && i + 1 < argc) reportPath = argv[++i];
  }

  if (mode == "cve-witness") {
    return runWitness(invariant);
  }

  auto rows = parseGoldenVectors(vectorsPath);
  size_t total = rows.size();
  size_t matches = 0;
  size_t mismatches = 0;
  std::vector<std::string> mismatchIds;

  double sumX = 0, sumY = 0, sumXX = 0, sumYY = 0, sumXY = 0;
  for (const auto& r : rows) {
    bool act = evalRow(r);
    if (act == r.expectedAccept) {
      ++matches;
    } else {
      ++mismatches;
      mismatchIds.push_back(r.id + " (exp=" + (r.expectedAccept ? "1" : "0") +
                            ", act=" + (act ? "1" : "0") + ")");
    }
    double x = r.expectedAccept ? 1.0 : 0.0;
    double y = act ? 1.0 : 0.0;
    sumX += x;
    sumY += y;
    sumXX += x * x;
    sumYY += y * y;
    sumXY += x * y;
  }

  double n = static_cast<double>(total);
  double num = n * sumXY - sumX * sumY;
  double den = std::sqrt((n * sumXX - sumX * sumX) * (n * sumYY - sumY * sumY));
  double pearsonR = (den > 0.0) ? (num / den) : (mismatches == 0 ? 1.0 : 0.0);
  double agreeRate = (total > 0) ? (static_cast<double>(matches) / n) : 0.0;
  double maxDrift = (mismatches == 0) ? 0.0 : 1.0;
  bool passed = (total > 0 && mismatches == 0);

  std::ostringstream out;
  out << "{\n"
      << "  \"schema_version\": \"capnproto-parity-report-v1\",\n"
      << "  \"upstream_repo\": \"https://github.com/capnproto/capnproto\",\n"
      << "  \"upstream_tag\": \"v1.6.1\",\n"
      << "  \"upstream_commit\": \"354f098fb7c927abedfcf5cc1b913bbe3abc28db\",\n"
      << "  \"compiler\": \"clang++ 18.1.3 -std=c++17 -O1 -g -fsanitize=address,undefined\",\n"
      << "  \"total_vectors\": " << total << ",\n"
      << "  \"checked_vectors\": " << total << ",\n"
      << "  \"matches\": " << matches << ",\n"
      << "  \"mismatches\": " << mismatches << ",\n"
      << "  \"agreement_rate\": " << (mismatches == 0 ? "1.0" : std::to_string(agreeRate)) << ",\n"
      << "  \"pearson_r\": " << (mismatches == 0 ? "1.0" : std::to_string(pearsonR)) << ",\n"
      << "  \"max_abs_drift\": " << (mismatches == 0 ? "0.0" : std::to_string(maxDrift)) << ",\n"
      << "  \"verdict\": \"" << (passed ? "PASS_EXACT_PARITY" : "FAIL_PARITY_DRIFT") << "\",\n"
      << "  \"embargo_status\": \"CLEAR_PUBLIC_PATCHED_UPSTREAM\",\n"
      << "  \"passed\": " << (passed ? "true" : "false") << ",\n"
      << "  \"mismatch_details\": [";
  for (size_t i = 0; i < mismatchIds.size(); ++i) {
    if (i > 0) out << ", ";
    out << "\"" << mismatchIds[i] << "\"";
  }
  out << "]\n}\n";

  if (!reportPath.empty()) {
    std::ofstream rf(reportPath, std::ios::binary);
    rf << out.str();
  }
  std::cout << out.str();
  return passed ? 0 : 1;
}
