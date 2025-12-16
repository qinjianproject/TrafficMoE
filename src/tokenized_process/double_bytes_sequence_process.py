'''
将流量数据包处理成16进制双字节形式
输入：流量包
输出：双字节序列
'''
import os
from tqdm import tqdm
import pandas as pd
import subprocess
import dpkt
import binascii
from scapy.all import *




class DoubleBytesEditTraffic:
    def __init__(self, pacp_files_path, first_N_packet, max_length):
        self.pcap_files_path = pacp_files_path
        self.pcap_file_list = [os.path.join(pacp_files_path, f) for f in os.listdir(pacp_files_path) if os.path.isfile(os.path.join(pacp_files_path, f))]
        self.first_N_packet = first_N_packet
        self.packet_df = pd.DataFrame(columns=["FlowOrChannel_path", "label", "text_a"])
        self.max_length = max_length

    def truncation_and_fill(self, combined_hex_data):
        # 将字符串按照空格分割成每四个字符一组
        hex_groups = combined_hex_data.split()
        
        # 如果最后一个组只有两个字符，补上“00”
        if len(hex_groups[-1]) == 2:
            hex_groups[-1] += "00"
        
        # 保留前128组，不足的部分用"0000"填充
        if len(hex_groups) < self.max_length:
            hex_groups.extend(["0"] * (self.max_length - len(hex_groups)))
        else:
            hex_groups = hex_groups[:self.max_length]
        
        # 返回处理后的结果
        result = " ".join(hex_groups)
        print(result)
        return result




    '''读取每个流的前n个数据包'''
    def modify_ethernet_and_ip(self, pcap_file, num_packets):
        hex_data_list1 = []
        with open(pcap_file, 'rb') as f:
            if "vpn" in pcap_file:
                def custom_hexdump(packet):
                    hex_data = ''.join([f'{byte:02x}' for byte in bytes(packet)])
                    formatted_hex_data = ' '.join(hex_data.split())
                    formatted_hex_data = ' '.join(
                        [formatted_hex_data[i:i + 4] for i in range(0, len(formatted_hex_data), 4)])
                    return formatted_hex_data

                packets = rdpcap(pcap_file)
                count = 0
                print("1--------------------------------------------------")
                for packet in packets:
                    if count >= num_packets:
                        break

                    if IP in packet:
                        packet[IP].src = '0.0.0.0'
                        packet[IP].dst = '0.0.0.0'
                    combined_hex_data1 = custom_hexdump(packet)
                    hex_data_list1.append(self.truncation_and_fill(combined_hex_data1))
                    # print(combined_hex_data1)
                    count += 1
            else:
                pcap = dpkt.pcap.Reader(f)
                count = 0
                print("2--------------------------------------------------")
                for ts, buf in pcap:
                    if count >= num_packets:
                        break

                    eth = dpkt.ethernet.Ethernet(buf)
                    # 将源IP和目的IP替换为00
                    eth.data.src = b'\x00\x00\x00\x00'
                    eth.data.dst = b'\x00\x00\x00\x00'
                    # 删除以太网头部
                    eth.data.data.sport = 0
                    eth.data.data.dport = 0
                    new_packet = eth.data.pack()
                    hex_data = binascii.hexlify(new_packet).decode('utf-8')
                    combined_hex_data = ' '.join(
                        hex_data[i:i + 2] + hex_data[i + 2:i + 4] for i in range(0, len(hex_data), 4))
                    hex_data_list1.append(self.truncation_and_fill(combined_hex_data))
                    # print(combined_hex_data)
                    count += 1
        return hex_data_list1



    def read_packet_in_16(self):
        for i in tqdm(range(len(self.pcap_file_list))):
            # print(self.pcap_file_list)
            hex_data_list = self.modify_ethernet_and_ip(self.pcap_file_list[i], self.first_N_packet)
            for hex_data in hex_data_list:
                label = os.path.basename(self.pcap_file_list[i]).split("_")[0]
                new_data = {"FlowOrChannel_path": self.pcap_file_list[i], "label":label, "text_a": hex_data}
                self.packet_df.loc[len(self.packet_df)] = new_data

        print(self.packet_df)
        # return self.packet_df
    
    def save_df(self):
        self.packet_df.to_csv(f"../../dataset/{os.path.basename(self.pcap_files_path)}.csv", index=False)



if __name__ == "__main__":
    BENIGN_Web_DoubleBytesEditTraffic = DoubleBytesEditTraffic("/home/qj/paper2-TrafficMoE/dataset/split_BENIGN+Web",3,128)
    BENIGN_Web_DoubleBytesEditTraffic.read_packet_in_16()
    BENIGN_Web_DoubleBytesEditTraffic.save_df()
