#ifndef __FLOW_H__
#define __FLOW_H__

#include <cassert>
#include <vector>
#include <unordered_map>
#include <string>
#include <cmath>
#include <iostream>
#include <algorithm>
#include <memory>
#include <cstring>
#include <chrono>
#include <iomanip>
#include <numeric>
#include "packet.h"  // Include the BasicPacketInfo header

#define SEP ","
#define BULK_BOUND 4
#define BULK_TIMEOUT 1000000
#define SUBFLOW_TIMEOUT 1000000
#define ACTIVE_TIMEOUT 5000000

class SummaryStatistics {
private:
    std::vector<double> data;

public:
    SummaryStatistics() {}

    // Move constructor and move assignment operator
    SummaryStatistics(SummaryStatistics &&o) = default;
    SummaryStatistics &operator=(SummaryStatistics &&o) = default;

    // Disable copy constructor and copy assignment operator
    SummaryStatistics(const SummaryStatistics &) = delete;
    SummaryStatistics &operator=(const SummaryStatistics &) = delete;

    void add_value(double value) { data.push_back(value); }

    double get_sum() const { return std::accumulate(data.begin(), data.end(), 0.0); }

    void print() const {
        for (double v : data) std::cout << v << ", ";
        std::cout << std::endl << "len=" << data.size() << std::endl;
    }

    double get_mean() const {
        if (data.empty()) return 0;
        return get_sum() / data.size();
    }

    double get_std() const {
        if (data.size() < 2) return 0;
        double mean = get_mean();
        double sq_sum =
            std::inner_product(data.begin(), data.end(), data.begin(), 0.0);
        return std::sqrt(sq_sum / data.size() - mean * mean);
    }

    double get_max() const {
        if (data.empty()) return 0;
        return *std::max_element(data.begin(), data.end());
    }

    double get_min() const {
        if (data.empty()) return 0;
        return *std::min_element(data.begin(), data.end());
    }

    size_t get_size() const { return data.size(); }

    double get_variance() const {
        if (data.size() < 2) return 0;
        double mean = get_mean();
        double sq_sum =
            std::inner_product(data.begin(), data.end(), data.begin(), 0.0);
        return (sq_sum / data.size()) - (mean * mean);
    }
};

class Flow {
private:
    // flow basic ip information
    std::string src_ip, dst_ip;
    uint16_t src_port, dst_port;
    uint8_t protocol;

    uint64_t flow_start_time = 0, latest_timestamp = 0;
    uint64_t start_active_time = 0, last_active_time = 0;

    bool is_bidirectional;
    std::string flow_id, label;

    // subflow features
    uint64_t subflow_last_pkt_timestamp = 0, subflow_count = 0;

    // flow time, stored in microseconds
    uint64_t flow_last_seen = 0;
    uint64_t last_seen[2] = {0, 0};

    // flow forward and backward packets
    std::vector<Packet> packets_buf[2];

    // forward and backward flags
    std::unordered_map<std::string, int> flag_counts[2];

    // data packet and min seg size
    uint64_t act_data_pkts_total[2] = {0, 0};
    uint64_t min_seg_size[2] = {60, 60};

    // windows size bytes of forward and backward
    uint64_t init_win_bytes[2] = {0, 0};

    // flow statistics
    SummaryStatistics flow_iat_stats, iat_stats[2],    // inter-arrival time
        flow_payload_stats, payload_stats[2],          // payload size
        flow_ttl_stats, ttl_stats[2],                  // ttl
        flow_header_size_stats, header_size_stats[2],  // header size
        flow_active_stats, flow_idle_stats;

    // bulk transmission features
    uint64_t bulk_duration[2] = {0, 0};
    uint64_t bulk_pkt_count[2] = {0, 0};
    uint64_t bulk_size_total[2] = {0, 0};
    uint64_t bulk_state_count[2] = {0, 0};
    uint64_t bulk_pkt_count_helper[2] = {0, 0};
    uint64_t bulk_start_helper[2] = {0, 0};
    uint64_t bulk_size_helper[2] = {0, 0};
    uint64_t bulk_last_timestamp[2] = {0, 0};

public:
    Flow() {}
    Flow(Packet &packet, std::string label = "UNKNOWN", bool isBidirectional = true)
        : is_bidirectional(isBidirectional), label(label) {
        first_packet(std::move(packet));
    }

    // move constructor and move assignment operator
    Flow(Flow &&o) = default;
    Flow &operator=(Flow &&o) = default;

    // Disable copy constructor and copy assignment operator
    Flow(const Flow &) = delete;
    Flow &operator=(const Flow &) = delete;

    void set_basic_flow_info(Packet &packet) {
        src_ip = packet.get_src_ip();
        dst_ip = packet.get_dst_ip();
        src_port = packet.get_src_port();
        dst_port = packet.get_dst_port();
        protocol = packet.get_protocol();
        flow_id = packet.generate_flow_id();
    }

    void first_packet(Packet &&packet) {
        uint64_t timestamp = packet.get_timestamp();
        flow_start_time = timestamp;
        start_active_time = last_active_time = timestamp;

        set_basic_flow_info(packet);
        add_packet(std::move(packet));
    }

    void add_packet(Packet &&packet) {
        uint64_t timestamp = packet.get_timestamp();
        latest_timestamp = std::max(timestamp, latest_timestamp);

        update_flow_bulk(packet);
        detect_update_subflows(packet);

        uint64_t payload_bytes = packet.get_payload_bytes();
        //修正方向
        // dir uses the internal convention: 0 = forward, 1 = backward.
        // For unidirectional flows, everything stays in slot 0.
        bool dir = is_bidirectional && !is_fwd_direction(packet);

        if (packets_buf[dir].empty()) init_win_bytes[dir] = packet.get_tcp_window();
        if (payload_bytes > 0) act_data_pkts_total[dir]++;

        flow_payload_stats.add_value(payload_bytes);
        payload_stats[dir].add_value(payload_bytes);

        flow_ttl_stats.add_value(packet.get_ttl());
        ttl_stats[dir].add_value(packet.get_ttl());

        flow_header_size_stats.add_value(packet.get_header_bytes());
        header_size_stats[dir].add_value(packet.get_header_bytes());

        if (last_seen[dir] > 0 && timestamp > last_seen[dir]) {
            iat_stats[dir].add_value(timestamp - last_seen[dir]);
        }
        if (flow_last_seen > 0 && timestamp > flow_last_seen) {
            flow_iat_stats.add_value(timestamp - flow_last_seen);
        }
        min_seg_size[dir] = std::min(min_seg_size[dir], packet.get_header_bytes());
        flow_last_seen = last_seen[dir] = latest_timestamp;
        packets_buf[dir].push_back(std::move(packet));
    }

    void update_active_idle_time(uint64_t timestamp) {
        if (timestamp < last_active_time) return;
        uint64_t delta = timestamp - last_active_time;
        if (delta > ACTIVE_TIMEOUT) {
            flow_idle_stats.add_value(delta);
            if (last_active_time > start_active_time)
                flow_active_stats.add_value(last_active_time - start_active_time);
            start_active_time = timestamp;
        }
        last_active_time = timestamp;
    }

    int get_flag_count(const std::string flag, bool dir) const {
        try {
            return flag_counts[dir].at(flag);
        } catch (const std::out_of_range &e) {
            // std::cerr << e.what() << std::endl;
        }
        return 0;
    }

    int get_flag_count(const std::string flag) const {
        try {
            return flag_counts[0].at(flag) + flag_counts[1].at(flag);
        } catch (const std::out_of_range &e) {
            // std::cerr << e.what() << std::endl;
        }
        return 0;
    }

    inline uint64_t get_duration() const { return flow_last_seen - flow_start_time; }

    double get_pkts_ps(bool dir) const {
        double seconds = get_duration() / 1e6;
        if (seconds > 0) return packets_buf[dir].size() / seconds;
        return 0;
    }

    double get_bytes_ps() const {
        double seconds = get_duration() / 1e6;
        if (seconds > 0) {
            double payload_bytes = payload_stats[0].get_sum();
            if (is_bidirectional) payload_bytes += payload_stats[1].get_sum();
            return payload_bytes / seconds;
        }
        return 0;
    }

    double get_pkts_ps() const {
        double seconds = get_duration() / 1e6;
        if (seconds > 0) return packet_count() / seconds;
        return 0;
    }

    double get_down_up_ratio() const {
        if (packets_buf[0].size() > 0)
            return packets_buf[1].size() / (double)packets_buf[0].size();
        return 0;
    }

    double get_avg_pkt_size() const {
        if (packet_count() > 0) return flow_payload_stats.get_sum() / packet_count();
        return 0;
    }

    double get_avg_segment_size(bool dir) const {
        if (packets_buf[dir].size() > 0)
            return payload_stats[dir].get_sum() / packets_buf[dir].size();
        return 0;
    }

    uint64_t packet_count() const {
        if (is_bidirectional)
            return packets_buf[0].size() + packets_buf[1].size();
        else
            return packets_buf[0].size();
    }

    void update_flags(Packet &packet, bool dir) {
        if (packet.has_flag_fin()) flag_counts[dir]["FIN"]++;
        if (packet.has_flag_syn()) flag_counts[dir]["SYN"]++;
        if (packet.has_flag_rst()) flag_counts[dir]["RST"]++;
        if (packet.has_flag_psh()) flag_counts[dir]["PSH"]++;
        if (packet.has_flag_ack()) flag_counts[dir]["ACK"]++;
        if (packet.has_flag_urg()) flag_counts[dir]["URG"]++;
        if (packet.has_flag_cwr()) flag_counts[dir]["CWR"]++;
        if (packet.has_flag_ece()) flag_counts[dir]["ECE"]++;
    }

    uint64_t get_subflow_bytes(bool dir) const {
        if (subflow_count > 0) return payload_stats[dir].get_sum() / subflow_count;
        return 0;
    }

    uint64_t get_subflow_packets(bool dir) const {
        if (subflow_count > 0) return packets_buf[dir].size() / subflow_count;
        return 0;
    }

    std::string dump_features() const {
        std::stringstream dump;

        dump << flow_id << SEP << src_ip << SEP << src_port << SEP << dst_ip << SEP
             << dst_port << SEP << std::to_string(protocol) << SEP << flow_start_time
             << SEP;  // 1-7

        dump << get_duration() << SEP                         // 8
             << (uint64_t)payload_stats[0].get_size() << SEP  // 9
             << (uint64_t)payload_stats[1].get_size() << SEP  // 10
             << (uint64_t)payload_stats[0].get_sum() << SEP   // 11
             << (uint64_t)payload_stats[1].get_sum() << SEP;  // 12

        if (payload_stats[0].get_size() > 0) {
            dump << payload_stats[0].get_max() << SEP   // 13
                 << payload_stats[0].get_min() << SEP   // 14
                 << payload_stats[0].get_mean() << SEP  // 15
                 << payload_stats[0].get_std() << SEP;  // 16
        } else
            dump << 0 << SEP << 0 << SEP << 0 << SEP << 0 << SEP;

        if (payload_stats[1].get_size() > 0) {
            dump << payload_stats[1].get_max() << SEP   // 17
                 << payload_stats[1].get_min() << SEP   // 18
                 << payload_stats[1].get_mean() << SEP  // 19
                 << payload_stats[1].get_std() << SEP;  // 20
        } else
            dump << 0 << SEP << 0 << SEP << 0 << SEP << 0 << SEP;

        // flow payload stats
        if (packets_buf[0].size() + packets_buf[1].size() > 0) {
            dump << flow_payload_stats.get_min() << SEP        // 21
                 << flow_payload_stats.get_max() << SEP        // 22
                 << flow_payload_stats.get_mean() << SEP       // 23
                 << flow_payload_stats.get_std() << SEP        // 24
                 << flow_payload_stats.get_variance() << SEP;  // 25
        } else
            dump << 0 << SEP << 0 << SEP << 0 << SEP << 0 << SEP << 0 << SEP;

        // packet header size
        dump << flow_header_size_stats.get_sum() << SEP
             << flow_header_size_stats.get_min() << SEP
             << flow_header_size_stats.get_max() << SEP
             << flow_header_size_stats.get_mean() << SEP
             << flow_header_size_stats.get_std() << SEP
             << header_size_stats[0].get_sum() << SEP
             << header_size_stats[0].get_min() << SEP
             << header_size_stats[0].get_max() << SEP
             << header_size_stats[0].get_mean() << SEP
             << header_size_stats[0].get_std() << SEP
             << header_size_stats[1].get_sum() << SEP
             << header_size_stats[1].get_min() << SEP
             << header_size_stats[1].get_max() << SEP
             << header_size_stats[1].get_mean() << SEP
             << header_size_stats[1].get_std() << SEP;

        // TTL
        dump << flow_ttl_stats.get_max() << SEP << flow_ttl_stats.get_min() << SEP
             << flow_ttl_stats.get_mean() << SEP << flow_ttl_stats.get_std() << SEP
             << ttl_stats[0].get_max() << SEP << ttl_stats[0].get_min() << SEP
             << ttl_stats[0].get_mean() << SEP << ttl_stats[0].get_std() << SEP
             << ttl_stats[1].get_max() << SEP << ttl_stats[1].get_min() << SEP
             << ttl_stats[1].get_mean() << SEP << ttl_stats[1].get_std() << SEP;

        dump << get_bytes_ps() << SEP << get_pkts_ps() << SEP;

        // inter-arrival time
        dump << flow_iat_stats.get_sum() << SEP << flow_iat_stats.get_mean() << SEP
             << flow_iat_stats.get_std() << SEP << flow_iat_stats.get_max() << SEP
             << flow_iat_stats.get_min() << SEP;
        if (packets_buf[0].size() > 1) {
            dump << iat_stats[0].get_sum() << SEP << iat_stats[0].get_mean() << SEP
                 << iat_stats[0].get_std() << SEP << iat_stats[0].get_max() << SEP
                 << iat_stats[0].get_min() << SEP;
        } else
            dump << 0 << SEP << 0 << SEP << 0 << SEP << 0 << SEP << 0 << SEP;

        if (packets_buf[1].size() > 1) {
            dump << iat_stats[1].get_sum() << SEP   // 44
                 << iat_stats[1].get_mean() << SEP  // 45
                 << iat_stats[1].get_std() << SEP   // 46
                 << iat_stats[1].get_max() << SEP   // 47
                 << iat_stats[1].get_min() << SEP;  // 48
        } else
            dump << 0 << SEP << 0 << SEP << 0 << SEP << 0 << SEP << 0 << SEP;

        dump << get_flag_count("PSH", 0) << SEP  // 49
             << get_flag_count("PSH", 1) << SEP  // 50
             << get_flag_count("URG", 0) << SEP  // 51
             << get_flag_count("URG", 1) << SEP  // 52
             << get_pkts_ps(0) << SEP            // 53
             << get_pkts_ps(1) << SEP;           // 54

        for (auto flag : {"FIN", "SYN", "RST", "PSH", "ACK", "URG", "CWR", "ECE"})
            dump << get_flag_count(flag) << SEP;  // 55-62

        dump << get_down_up_ratio() << SEP        // 63
             << get_avg_pkt_size() << SEP         // 64
             << get_avg_segment_size(0) << SEP    // 65
             << get_avg_segment_size(1) << SEP    // 66
             << get_avg_bytes_per_bulk(0) << SEP  // 67
             << get_avg_pkts_per_bulk(0) << SEP   // 68
             << get_avg_bulk_rate(0) << SEP       // 69
             << get_avg_bytes_per_bulk(1) << SEP  // 70
             << get_avg_pkts_per_bulk(1) << SEP   // 71
             << get_avg_bulk_rate(1) << SEP       // 72
             << get_subflow_packets(0) << SEP     // 73
             << get_subflow_bytes(0) << SEP       // 74
             << get_subflow_packets(1) << SEP     // 75
             << get_subflow_bytes(1) << SEP       // 76
             << init_win_bytes[0] << SEP          // 77
             << init_win_bytes[1] << SEP          // 78
             << act_data_pkts_total[0] << SEP     // 79
             << act_data_pkts_total[1] << SEP     // 80
             << min_seg_size[0] << SEP            // 81
             << min_seg_size[1] << SEP;           // 82

        if (flow_active_stats.get_size() > 0) {
            dump << flow_active_stats.get_mean() << SEP  // 83
                 << flow_active_stats.get_std() << SEP   // 84
                 << flow_active_stats.get_max() << SEP   // 85
                 << flow_active_stats.get_min() << SEP;  // 86
        } else
            dump << 0 << SEP << 0 << SEP << 0 << SEP << 0 << SEP;

        if (flow_idle_stats.get_size() > 0) {
            dump << flow_idle_stats.get_mean() << SEP  // 87
                 << flow_idle_stats.get_std() << SEP   // 88
                 << flow_idle_stats.get_max() << SEP   // 89
                 << flow_idle_stats.get_min() << SEP;  // 90
        } else
            dump << 0 << SEP << 0 << SEP << 0 << SEP << 0 << SEP;

        dump << label;  // 91
        return dump.str();
    }

    void set_label(const std::string &label) { this->label = label; }
    std::string get_label() const { return label; }

    uint64_t get_start_time() const { return flow_start_time; }
    std::string get_flow_id() const { return flow_id; }

private:
    inline bool is_fwd_direction(Packet &pkt) const {
        return src_ip == pkt.get_src_ip();
    }

    // Handling bulk transmission, bulk size is defined as 4 packets
    void update_flow_bulk(Packet &packet) {
        // make sure the current packet is a data packet with non-empty payloads
        uint64_t payload_bytes = packet.get_payload_bytes();
        if (payload_bytes == 0) return;

        uint64_t timestamp = packet.get_timestamp();
        // TODO how to handle unordered packets
        if (timestamp < latest_timestamp) return;

        // For unidirectional flows, keep everything in slot 0.
        // For bidirectional flows, dir uses the internal convention: 0 = forward, 1 = backward.
        bool dir = is_bidirectional && !is_fwd_direction(packet);

        // If the backward bulk occurs more recent than forward direction, then
        // reset fwd_bulk start helper. We are waiting for the start of a
        // forward bulk transmission.
        if (bulk_last_timestamp[!dir] > bulk_start_helper[dir])
            bulk_start_helper[dir] = 0;

        // If we are at the state of waiting for the start of a forward bulk
        // transmission, then the forward bulk starts.
        if (bulk_start_helper[dir] == 0) {
            bulk_start_helper[dir] = timestamp;
            bulk_pkt_count_helper[dir] = 1;
            bulk_size_helper[dir] = payload_bytes;
            bulk_last_timestamp[dir] = timestamp;
        } else {  // else we are already in the forward bulk state.
            if (timestamp - bulk_last_timestamp[dir] > BULK_TIMEOUT) {
                // If the time gap is larger than BULK_TIMEOUT, too much idle time,
                // we restart a forward bulk transmission.
                bulk_start_helper[dir] = timestamp;
                bulk_last_timestamp[dir] = timestamp;
                bulk_pkt_count_helper[dir] = 1;
                bulk_size_helper[dir] = payload_bytes;
            } else {  // else we continue the forward bulk transmission
                bulk_pkt_count_helper[dir]++;
                bulk_size_helper[dir] += payload_bytes;
                if (bulk_pkt_count_helper[dir] == BULK_BOUND) {
                    // if we reach the bulk limit, start a new bulk.
                    bulk_state_count[dir]++;
                    bulk_pkt_count[dir] += bulk_pkt_count_helper[dir];
                    bulk_size_total[dir] += bulk_size_helper[dir];
                    bulk_duration[dir] += timestamp - bulk_start_helper[dir];
                } else if (bulk_pkt_count_helper[dir] > BULK_BOUND) {
                    // continue the bulk even it exceeds BULK_BOUND
                    bulk_pkt_count[dir]++;
                    bulk_size_total[dir] += payload_bytes;
                    bulk_duration[dir] += timestamp - bulk_last_timestamp[dir];
                }
                bulk_last_timestamp[dir] = timestamp;
            }
        }
    }

    void detect_update_subflows(Packet &packet) {
        uint64_t timestamp = packet.get_timestamp();
        if (subflow_last_pkt_timestamp == -1) subflow_last_pkt_timestamp = timestamp;

        if (timestamp - subflow_last_pkt_timestamp > SUBFLOW_TIMEOUT) {
            subflow_count++;
            update_active_idle_time(timestamp);
        }
        subflow_last_pkt_timestamp = timestamp;
    }

    // get bulk duration in seconds
    double get_bulk_duration(bool dir) const {
        return bulk_duration[dir] / 1000000.0;
    }

    // client average bytes per bulk
    uint64_t get_avg_bytes_per_bulk(bool dir) const {
        if (bulk_state_count[dir] != 0)
            return bulk_size_total[dir] / bulk_state_count[dir];
        return 0;
    }

    // client average packets per bulk
    uint64_t get_avg_pkts_per_bulk(bool dir) const {
        if (bulk_state_count[dir] != 0)
            return bulk_pkt_count[dir] / bulk_state_count[dir];
        return 0;
    }

    // client average bulk rate
    uint64_t get_avg_bulk_rate(bool dir) const {
        double duration = get_bulk_duration(dir);
        if (duration > 0) return (uint64_t)(bulk_size_total[dir] / duration);
        return 0;
    }
};
#endif  // __FLOW_H__
