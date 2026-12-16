#ifndef __PACKET_H__
#define __PACKET_H__

#include <string>
#include <cstdint>

// Basic Packet information
class Packet {
private:
    std::string src_ip;
    std::string dst_ip;
    uint16_t src_port;
    uint16_t dst_port;
    uint8_t protocol;
    uint64_t timestamp;

    std::string flow_id;

    uint8_t tcp_flag = 0;
    uint8_t ttl = 0;
    uint64_t tcp_window = 0;
    uint64_t header_bytes = 0;
    uint64_t payload_bytes = 0;

public:
    Packet() {}

    Packet(const std::string &src_ip, const std::string &dst_ip, uint16_t src_port,
           uint16_t dst_port, uint8_t protocol, uint64_t timestamp)
        : src_ip(src_ip),
          dst_ip(dst_ip),
          src_port(src_port),
          dst_port(dst_port),
          protocol(protocol),
          timestamp(timestamp) {
        generate_flow_id();
    }

    Packet(const Packet &o) = delete;
    Packet &operator=(const Packet &o) = delete;

    Packet(Packet &&o) = default;
    Packet &operator=(Packet &&o) = default;

    void clear() {
        src_ip = dst_ip = flow_id = "";
        src_port = dst_port = protocol = 0;
        timestamp = payload_bytes = tcp_window = header_bytes = 0;
        tcp_flag = 0;
    }
    std::string generate_flow_id() {
        if (src_ip < dst_ip)
            this->flow_id = fwd_flow_id();
        else
            this->flow_id = bwd_flow_id();
        return this->flow_id;
    }

    std::string fwd_flow_id() const {
        return src_ip + ":" + std::to_string(src_port) + "-" + dst_ip + ":" +
               std::to_string(dst_port) + "-" + std::to_string(protocol);
    }

    std::string bwd_flow_id() const {
        return dst_ip + ":" + std::to_string(dst_port) + "-" + src_ip + ":" +
               std::to_string(src_port) + "-" + std::to_string(protocol);
    }

    const std::string &get_src_ip() const { return src_ip; }

    void set_src_ip(const std::string &src_ip) { this->src_ip = src_ip; }

    const std::string &get_dst_ip() const { return dst_ip; }

    void set_dst_ip(const std::string &dst_ip) { this->dst_ip = dst_ip; }

    uint16_t get_src_port() const { return src_port; }

    void set_src_port(uint16_t src_port) { this->src_port = src_port; }

    uint16_t get_dst_port() const { return dst_port; }

    void set_dst_port(uint16_t dst_port) { this->dst_port = dst_port; }

    uint8_t get_protocol() const { return protocol; }

    void set_protocol(uint8_t protocol) { this->protocol = protocol; }

    uint64_t get_timestamp() const { return timestamp; }

    void set_timestamp(uint64_t timestamp) { this->timestamp = timestamp; }

    uint64_t get_payload_bytes() const { return payload_bytes; }

    void set_payload_bytes(uint64_t payload_bytes) {
        this->payload_bytes = payload_bytes;
    }

    // uint64_t get_payload_packets() { return ++payload_packets; }

    uint64_t get_header_bytes() const { return header_bytes; }

    void set_ttl(uint8_t ttl) { this->ttl = ttl; }
    int get_ttl() const { return ttl; }

    void set_header_bytes(uint64_t header_bytes) {
        this->header_bytes = header_bytes;
    }

    bool has_flag_fin() const { return (tcp_flag & 0x01) != 0; }
    void set_flag_fin(bool flag_fin) {
        tcp_flag = flag_fin ? (tcp_flag | 0x01) : (tcp_flag & 0xfe);
    }

    bool has_flag_syn() const { return (tcp_flag & 0x02) != 0; }
    void set_flag_syn(bool flag_syn) {
        tcp_flag = flag_syn ? (tcp_flag | 0x02) : (tcp_flag & 0xfd);
    }

    bool has_flag_rst() const { return (tcp_flag & 0x04) != 0; }
    void set_flag_rst(bool flag_rst) {
        tcp_flag = flag_rst ? (tcp_flag | 0x04) : (tcp_flag & 0xfb);
    }

    bool has_flag_psh() const { return (tcp_flag & 0x08) != 0; }
    void set_flag_psh(bool flag_psh) {
        tcp_flag = flag_psh ? (tcp_flag | 0x08) : (tcp_flag & 0xf7);
    }

    bool has_flag_ack() const { return (tcp_flag & 0x10) != 0; }
    void set_flag_ack(bool flag_ack) {
        tcp_flag = flag_ack ? (tcp_flag | 0x10) : (tcp_flag & 0xef);
    }

    bool has_flag_urg() const { return (tcp_flag & 0x20) != 0; }
    void set_flag_urg(bool flag_urg) {
        tcp_flag = flag_urg ? (tcp_flag | 0x20) : (tcp_flag & 0xdf);
    }

    bool has_flag_ece() const { return (tcp_flag & 0x40) != 0; }
    void set_flag_ece(bool flag_ece) {
        tcp_flag = flag_ece ? (tcp_flag | 0x40) : (tcp_flag & 0xbf);
    }

    bool has_flag_cwr() const { return (tcp_flag & 0x80) != 0; }
    void set_flag_cwr(bool flag_cwr) {
        tcp_flag = flag_cwr ? (tcp_flag | 0x80) : (tcp_flag & 0x7f);
    }

    uint64_t get_tcp_window() const { return tcp_window; }

    void set_tcp_window(uint64_t tcp_window) { this->tcp_window = tcp_window; }

    bool empty() const { return src_ip.empty() || dst_ip.empty(); }
};

#endif  // __PACKET_H__
