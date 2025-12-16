''' 构建数据集 '''
import pandas as pd
from dataset_config import *
import os
import binascii
import scapy.all as scapy
from scapy.all import load_layer
import re
import os
from deep_translator import GoogleTranslator
# load_layer("tls")
from tqdm import tqdm
import subprocess
import json
from collections import OrderedDict

MAX_PACKET_LENGTH = 1024
HEX_PACKET_START_INDEX = 0  # 0 # 48 # 76





class TaskDataGenerator:
    def __init__(self):
        # 初始化模板字典
        self.template = {
            "classification": {"input": "classification in {task_description}: \n{input}", "output": "{output}"},
            "generate": {"input": "generate {task_description}: \n{input}", "output": "{output}"},  
            "fill": {"input": "fill in the blank: \n{input}", "output": "{output}"},
            "denoising": {"input": "alarm denoising: \n{input}", "output": "{output}"},
            # "analysis": {"input": "You are an excellent network security expert and log analysis expert, the following alarm log is a true alarm, please give the research basis, 100 words or less: \n ", "attack_type": "{attack_type}", "payload": "{payload}", "request": "{request}", "response": "{response}" , "output": "{output}"}  
            "analysis": {"input": "You are an excellent network security expert and log analysis expert, the following alarm log is a true alarm, please give the research basis, 100 words or less: \n{input}", "output": "{output}"}
        }
        self.dataset = pd.DataFrame()

    def add_template(self, task_name, input_template, output_template):
        """
        添加一个新的任务模板。

        :param task_name: 任务名称（例如：'classification', 'generate' 等）
        :param input_template: 输入模板（字符串）
        :param output_template: 输出模板（字符串）
        """
        self.template[task_name] = {"input": input_template, "output": output_template}

    def get_data(self, task, task_description=None, input=None, output=None, payload=None, request=None, response=None, attack_type=None):
        """
        获取任务对应的数据格式。

        :param task: 任务类型（例如：'classification', 'generate' 等）
        :param task_description: 任务描述
        :param input: 输入数据
        :param output: 输出标签
        :return: 构造好的任务数据（字典）
        """
        # 根据任务类型从模板中获取数据
        if task not in self.template:
            raise ValueError(f"任务类型 '{task}' 不存在，请先添加模板或选择已有模板。")

        task_template = self.template[task]
        if task == "analysis":
            # input_data = task_template["input"]
            # attack_type = task_template["attack_type"].format(attack_type=attack_type)
            # payload_data = task_template["payload"].format(payload=payload)
            # request_data = task_template["request"].format(request=request)
            # response_data = task_template["response"].format(response=response)
            # output_data = task_template["output"].format(output=output)
            
            # return {"task": input_data.split(":")[0], "input": input_data, "attack_type": attack_type, "payload": payload_data, "request": request_data, "response": response_data, "output": output_data}
            input_data = task_template["input"].format(input=input)
            output_data = task_template["output"].format(output=output)
            # print("---input")
            # print(input_data)
            # print("---output")
            # print(output_data)
        else:
            input_data = task_template["input"].format(task_description=task_description, input=input)
            output_data = task_template["output"].format(output=output)

        return {"task": input_data.split(":")[0], "input": input_data, "output": output_data}
    
    def read_dataset_from_json_1(self, path):
        self.dataset = pd.read_json(path, lines=True)
        print(self.dataset.head())


    def read_dataset_from_json_2(self, path):
        self.dataset = pd.read_json(path)
        print(self.dataset.head())


    def write_dataset_to_json(self, dataset, output_path):
        dataset.to_json(output_path, orient='records', lines=True)


    def build_packet_data(self, pcap_file, packet_feature="traffic words"):
        build_data = []
        label = os.path.basename(pcap_file).split("_")[0]


        # elif packet_feature == "traffic words2":
        #     tmp_path = "tmp1.txt"
        #     label = os.path.basename(pcap_file).split("_")[0]
        #     # print(label)

        #     # tshark 3.6.16
        #     tcp_fields = ["frame.encap_type", "frame.offset_shift", "frame.time_delta",
        #               "frame.time_relative", "frame.number", "frame.len", "frame.marked", "frame.protocols",
        #               "ip.version", "ip.hdr_len", "ip.dsfield", "ip.dsfield.dscp", "ip.dsfield.ecn", "ip.len", "ip.id",
        #               "ip.flags", "ip.flags.rb", "ip.flags.df", "ip.flags.mf", "ip.frag_offset", "ip.ttl", "ip.proto",
        #               "ip.checksum", "ip.checksum.status", "tcp.stream",
        #               "tcp.completeness", "tcp.len", "tcp.seq", "tcp.nxtseq", "tcp.ack", "tcp.hdr_len", "tcp.flags",
        #               "tcp.flags.res", "tcp.flags.cwr", "tcp.flags.urg", "tcp.flags.ack",
        #               "tcp.flags.push", "tcp.flags.reset", "tcp.flags.syn", "tcp.flags.fin", "tcp.flags.str", "tcp.window_size",
        #               "tcp.window_size_scalefactor", "tcp.checksum", "tcp.checksum.status", "tcp.urgent_pointer", "tcp.time_relative",
        #               "tcp.time_delta", "tcp.analysis.bytes_in_flight", "tcp.analysis.push_bytes_sent", "tcp.segment", "tcp.segment.count",
        #               "tcp.reassembled.length", "tls.record.content_type", "tls.record.version", "tls.record.length", "tcp.payload"]
            

        #     udp_fields = ["frame.encap_type", "frame.offset_shift", "frame.time_delta",
        #               "frame.time_relative", "frame.number", "frame.len", "frame.marked", "frame.protocols",
        #               "ip.version", "ip.hdr_len", "ip.dsfield", "ip.dsfield.dscp", "ip.dsfield.ecn", "ip.len", "ip.id",
        #               "ip.flags", "ip.flags.rb", "ip.flags.df", "ip.flags.mf", "ip.frag_offset", "ip.ttl", "ip.proto",
        #               "ip.checksum", "ip.checksum.status", 
        #             #   "udp.srcport", "udp.dstport", 
        #               "udp.length", "udp.checksum", "udp.checksum.status", "udp.stream", "data.len", "udp.time_relative", "udp.time_delta", "udp.payload"]
            
            
            
        #     # fields = ["frame.encap_type", "frame.offset_shift", "frame.time_delta",
        #     #           "frame.time_relative", "frame.number", "frame.len", "frame.marked", "frame.protocols", "eth.dst",
        #     #           "eth.dst_resolved", "eth.dst.oui", "eth.dst.oui_resolved", "eth.dst.lg", "eth.dst.ig", "eth.src",
        #     #           "eth.src_resolved", "eth.src.oui", "eth.src.oui_resolved", "eth.src.lg", "eth.src.ig", "eth.type",
        #     #           "ip.version", "ip.hdr_len", "ip.dsfield", "ip.dsfield.dscp", "ip.dsfield.ecn", "ip.len", "ip.id",
        #     #           "ip.flags", "ip.flags.rb", "ip.flags.df", "ip.flags.mf", "ip.frag_offset", "ip.ttl", "ip.proto",
        #     #           "ip.checksum", "ip.checksum.status", "ip.src", "ip.dst", "tcp.srcport", "tcp.dstport", "tcp.stream",
        #     #           "tcp.completeness", "tcp.len", "tcp.seq", "tcp.nxtseq", "tcp.ack", "tcp.hdr_len", "tcp.flags",
        #     #           "tcp.flags.res", "tcp.flags.cwr", "tcp.flags.urg", "tcp.flags.ack",
        #     #           "tcp.flags.push", "tcp.flags.reset", "tcp.flags.syn", "tcp.flags.fin", "tcp.flags.str", "tcp.window_size",
        #     #           "tcp.window_size_scalefactor", "tcp.checksum", "tcp.checksum.status", "tcp.urgent_pointer", "tcp.time_relative",
        #     #           "tcp.time_delta", "tcp.analysis.bytes_in_flight", "tcp.analysis.push_bytes_sent", "tcp.segment", "tcp.segment.count",
        #     #           "tcp.reassembled.length", "tls.record.content_type", "tls.record.version", "tls.record.length", "tcp.payload"]


        #     # fields = ["frame.encap_type", "frame.time", "frame.offset_shift", "frame.time_epoch", "frame.time_delta",
        #     #           "frame.time_relative", "frame.number", "frame.len", "frame.marked", "frame.protocols", "eth.dst",
        #     #           "eth.dst_resolved", "eth.dst.oui", "eth.dst.oui_resolved", "eth.dst.lg", "eth.dst.ig", "eth.src",
        #     #           "eth.src_resolved", "eth.src.oui", "eth.src.oui_resolved", "eth.src.lg", "eth.src.ig", "eth.type",
        #     #           "ip.version", "ip.hdr_len", "ip.dsfield", "ip.dsfield.dscp", "ip.dsfield.ecn", "ip.len", "ip.id",
        #     #           "ip.flags", "ip.flags.rb", "ip.flags.df", "ip.flags.mf", "ip.frag_offset", "ip.ttl", "ip.proto",
        #     #           "ip.checksum", "ip.checksum.status", "ip.src", "ip.dst", "tcp.srcport", "tcp.dstport", "tcp.stream",
        #     #           "tcp.completeness", "tcp.len", "tcp.seq", "tcp.nxtseq", "tcp.ack", "tcp.hdr_len", "tcp.flags",
        #     #           "tcp.flags.res", "tcp.flags.ns", "tcp.flags.cwr", "tcp.flags.ecn", "tcp.flags.urg", "tcp.flags.ack",
        #     #           "tcp.flags.push", "tcp.flags.reset", "tcp.flags.syn", "tcp.flags.fin", "tcp.flags.str", "tcp.window_size",
        #     #           "tcp.window_size_scalefactor", "tcp.checksum", "tcp.checksum.status", "tcp.urgent_pointer", "tcp.time_relative",
        #     #           "tcp.time_delta", "tcp.analysis.bytes_in_flight", "tcp.analysis.push_bytes_sent", "tcp.segment", "tcp.segment.count",
        #     #           "tcp.reassembled.length", "tls.record.content_type", "tls.record.version", "tls.record.length", "tcp.payload"]

        #     # tshark 2.6.10
        #     # fields = ["frame.encap_type", "frame.time", "frame.offset_shift", "frame.time_epoch", "frame.time_delta",
        #     #         "frame.time_relative", "frame.number", "frame.len", "frame.marked", "frame.protocols", "eth.dst",
        #     #         "eth.dst_resolved", "eth.src", "eth.src_resolved", "eth.type",
        #     #         "ip.version", "ip.hdr_len", "ip.dsfield", "ip.dsfield.dscp", "ip.dsfield.ecn", "ip.len", "ip.id",
        #     #         "ip.flags", "ip.flags.rb", "ip.flags.df", "ip.flags.mf", "ip.frag_offset", "ip.ttl", "ip.proto",
        #     #         "ip.checksum", "ip.checksum.status", "ip.src", "ip.dst", "tcp.srcport", "tcp.dstport", "tcp.stream",
        #     #         "tcp.len", "tcp.seq", "tcp.nxtseq", "tcp.ack", "tcp.hdr_len", "tcp.flags",
        #     #         "tcp.flags.res", "tcp.flags.ns", "tcp.flags.cwr", "tcp.flags.ecn", "tcp.flags.urg", "tcp.flags.ack",
        #     #         "tcp.flags.push", "tcp.flags.reset", "tcp.flags.syn", "tcp.flags.fin", "tcp.flags.str",
        #     #         "tcp.window_size", "tcp.window_size_scalefactor", "tcp.checksum", "tcp.checksum.status", "tcp.urgent_pointer",
        #     #         "tcp.time_relative", "tcp.time_delta", "tcp.analysis.bytes_in_flight", "tcp.analysis.push_bytes_sent", "tcp.segment",
        #     #         "tcp.segment.count", "tcp.reassembled.length", "tcp.payload", "udp.srcport", "udp.dstport", "udp.length",
        #     #         "udp.checksum", "udp.checksum.status", "udp.stream", "data.len"]

        #     if "TCP" in os.path.basename(pcap_file):
        #         extract_str = " -e " + " -e ".join(tcp_fields) + " "
        #         cmd = "tshark -r " + pcap_file + extract_str + "-T fields -Y 'tcp' -c 3 > " + tmp_path
        #         os.system(cmd)

        #         with open(tmp_path, "r", encoding="utf-8") as fin:
        #             lines = fin.readlines()
        #         for line in lines:
        #             packet_data = ""
        #             values = line[:-1].split("\t")

        #             packet_data += tcp_fields[0] + ": " + values[0]
        #             for field, value in zip(tcp_fields[1:], values[1:]):
        #                 if field == "tcp.flags.str":
        #                     value = value.encode("unicode_escape").decode("unicode_escape")
        #                 if field == "tcp.payload":
        #                     value = value[:1000] if len(value) > 1000 else value
        #                 if value == "":
        #                     continue
        #                 packet_data += ", "
        #                 packet_data += field + ": " + value

        #             build_data.append(packet_data)
        #     if "UDP" in os.path.basename(pcap_file):
        #         extract_str = " -e " + " -e ".join(udp_fields) + " "
        #         cmd = "tshark -r " + pcap_file + extract_str + "-T fields -Y 'udp' -c 3 > " + tmp_path
        #         os.system(cmd)

        #         with open(tmp_path, "r", encoding="utf-8") as fin:
        #             lines = fin.readlines()
        #         for line in lines:
        #             packet_data = ""
        #             values = line[:-1].split("\t")

        #             packet_data += udp_fields[0] + ": " + values[0]
        #             for field, value in zip(udp_fields[1:], values[1:]):
        #                 if field == "udp.payload":
        #                     value = value[:1000] if len(value) > 1000 else value
        #                 if value == "":
        #                     continue
        #                 packet_data += ", "
        #                 packet_data += field + ": " + value

        #             build_data.append(packet_data)

        return build_data, label

'''
# # 示例：使用 TaskDataGenerator 类
# generator = TaskDataGenerator()

# # 获取一个分类任务数据
# task_data = generator.get_data("classification", "weather", "temperature is high", "hot")
# print(task_data)

# # 添加一个新的任务模板
# generator.add_template("translation", "translate {task_description} text: {input}", "{output}")

# # 获取一个翻译任务数据
# translation_data = generator.get_data("translation", "English to French", "Hello, how are you?", "Bonjour, comment ça va?")
# print(translation_data)


# # 将现有数据处理成json文件格式
# {
#     "task_description": "xxx", # 可选项
#     "input": "xxx", # 必选项
#     "output": "xxx" # 必选项
# }
'''



# TODO: 分类任务 from TrafficLLM
# generator = TaskDataGenerator()
# generator.read_dataset_from_json_1("/home/qj/paper2-TrafficMoE/dataset_demo/classification_task/TrafficLLM_Datasets/iscx-tor-2016/iscx-tor-2016_detection_packet_train.json")

# VPN_prefix = "Given the following traffic data <packet> that contains protocol fields, traffic features, and payloads. Please conduct the encrypted VPN detection task to determine which behavior or application category the VPN encrypted traffic belongs to. The categories include 'aim, bittorrent, email, facebook, ftps, hangout, icq, netflix, sftp, skype, spotify, vimeo, voipbuster, youtube'.\n"

# Tor_prefix = "Given the following traffic data <packet> that contains protocol fields, traffic features, and payloads. Please conduct the TOR BEHAVIOR DETECTION TASK to determine which behavior or application category the traffic belongs to under the Tor network. The categories include 'audio, browsing, chat, file, mail, p2p, video, voip'.\n<packet>: "

# APT_prefix = "Given the following traffic data <packet> that contains protocol fields, traffic features, and payloads. Please conduct the APT DETECTION TASK to determine which behavior or application category the traffic belongs to under the APT attacks. The categories include 'APT and normal'.\n<packet>: "

# prefix = Tor_prefix

# task_description = "(audio, browsing, chat, file, mail, p2p, video, voip)"



# def process_cls(df, prefix, task_description):
#     # 删除 "instruction" 列中的特定前缀
#     df['instruction'] = df['instruction'].str.replace(prefix, '', regex=False)
#     df = df.rename(columns={'instruction': 'input'})
#     df["task_description"] = task_description
#     return df



# generator.dataset = process_cls(generator.dataset, prefix, task_description)
# print(generator.dataset)

# # generator.write_dataset_to_json(os.path.join(APT_Attack_Traffic_Detection_path, "APT_Attack_Traffic_Detection_train.json"))

# dataset = []
# for i in range(generator.dataset.shape[0]):
#     task_data = generator.get_data("classification", generator.dataset["task_description"][i], generator.dataset["input"][i], generator.dataset["output"][i])
#     dataset.append(task_data)

# dataset_df = pd.DataFrame(dataset)
# print(dataset_df)
# generator.write_dataset_to_json(dataset_df, os.path.join(Tor_Traffic_Classification_path, "raw_Tor_Traffic_Classification.json"))







# TODO: 分类任务 from raw_pcap_file
# step1:
# generator = TaskDataGenerator()

# path = "/home/qj/paper2-TrafficMoE/dataset_demo/classification_task/Web"
# pcap_file_path_list = [os.path.join(path, f) for f in os.listdir(path) if os.path.isfile(os.path.join(path, f))]
# print(len(pcap_file_path_list))


# df = pd.DataFrame(columns=["instruction", "output"])
# for pcap_file in tqdm(pcap_file_path_list):
#     tmp_result, label = generator.build_packet_data(pcap_file)

#     for i in range(len(tmp_result)):
#         tmp_df = pd.DataFrame({"instruction": [tmp_result[i]], "output": [label]})
#         df = pd.concat([df, tmp_df], ignore_index=True)

# df = df.sample(frac=1).reset_index(drop=True)
# print(df.shape)
# generator.write_dataset_to_json(df, "/home/qj/paper2-TrafficMoE/dataset_demo/classification_task/Web_new.json")

# step2:
generator = TaskDataGenerator()
generator.read_dataset_from_json_1("/home/qj/paper2-TrafficMoE/dataset_demo/classification_task/Web.json")
def process_cls(df, task_description):
    # 删除 "instruction" 列中的特定前缀
    # df['instruction'] = df['instruction'].str.replace(prefix, '', regex=False)
    df = df.rename(columns={'instruction': 'input'})
    df["task_description"] = task_description
    # malware_list = ['systembc', 'quasar', 'qbot', 'lokibot', 'dharma', 'privateloader', 'azorult', 'gcleaner', 'lumma', 'exla', 'risepro', 'wshrat', 'metamorfo', 'revil', 'mirai']
    # df = df[df.loc[:, "output"].isin(malware_list)]
    # df = df.reset_index()
    return df

print(set(generator.dataset["output"].tolist()))

task_description = "(XSS, SqlInjection, Uploading, CommandInjection, BrowserHijacking, Backdoor)"

generator.dataset = process_cls(generator.dataset, task_description)
print(set(generator.dataset["output"].tolist()))
print(generator.dataset)


dataset = []
for i in range(generator.dataset.shape[0]):
    task_data = generator.get_data("classification", generator.dataset["task_description"][i], generator.dataset["input"][i], generator.dataset["output"][i])
    dataset.append(task_data)

dataset_df = pd.DataFrame(dataset)
print(dataset_df)

folder_path = Web_Attack_Traffic_Detection_path
if not os.path.exists(folder_path):
    os.mkdir(folder_path)
generator.write_dataset_to_json(dataset_df, os.path.join(folder_path, "Web_Attack_Traffic_Detection.json"))





# TODO: 流量生成任务

# {
#     "instruction": "你是一位经验丰富的网络安全运营专家，你在判断一条告警信息所抓取的攻击事件是否真的攻击成功。给出攻击类型和攻击成功与否的判断。告警信息如下: ",
#     "input": "载荷：nan。请求内容：GET /dv/vulnerabilities/sqli/?id=1%27&Submit=Submit HTTP/1.1\nHost: 205.174.165.68\nUser-Agent: Mozilla/5.0 (X11; Linux x86_64; rv:45.0) Gecko/20100101 Firefox/45.0\nAccept: text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8\nAccept-Language: en-US,en;q=0.5\nAccept-Encoding: gzip, deflate\nReferer: http://205.174.165.68/dv/vulnerabilities/sqli/?id=1%27+and+1%3D1+union+select+user%2C+password+from+users%23&Submit=Submit\nCookie: security=low; PHPSESSID=5dfcuh85kg0vvidf8nrsjtbob5\nConnection: keep-alive\n\n\n\n。响应内容：HTTP/1.1 200 OK\nDate: Thu, 06 Jul 2017 13:41:20 GMT\nServer: Apache/2.4.18 (Ubuntu)\nExpires: Thu, 19 Nov 1981 08:52:00 GMT\nCache-Control: no-store, no-cache, must-revalidate, post-check=0, pre-check=0\nPragma: no-cache\nVary: Accept-Encoding\nContent-Encoding: gzip\nContent-Length: 141\nKeep-Alive: timeout=5, max=100\nConnection: Keep-Alive\nContent-Type: text/html; charset=UTF-8\n\n\n\n<pre>You have an error in your SQL syntax; check the manual that corresponds to your MySQL server version for the right syntax to use near ''1''' at line 1</pre>。",
#     "output": "攻击类型：事件漏洞；是否成功：成功"
# }

# "generate": {"input": "generate {task_description}: \n: {input}", "output": "{output}"},  

# generator = TaskDataGenerator()
# generator.read_dataset_from_json_2("/home/qj/paper2-TrafficMoE/dataset_demo/AlarmDenoising_task/processed_ft_data.json")


# translate_task = {
#     '权限和控制': "Command and control", 
#     '数据窃取': "Data theft", 
#     '恶意软件': "Malware", 
#     '后门': "Backdoor", 
#     '僵尸木马': "Zombie Trojan", 
#     '挖矿': "Mine", 
#     '其他': "Other", 
#     '事件漏洞': "Event vulnerability", 
#     '扫描爆破': "Scanning explode"
# }


# def process_generate(df):
#     # 1. 删除instruction列
#     df = df.drop(columns=['instruction'])
#     # 2. 提取input列
#     def extract_request_response(text):
#         # 查找"请求内容："和"响应内容："的索引位置
#         start_str = "请求内容："
#         end_str = "响应内容："
        
#         # 获取“请求内容”和“响应内容”之间的部分
#         start_idx = text.find(start_str) + len(start_str)
#         end_idx = text.find(end_str)
        
#         if start_idx != -1 and end_idx != -1:
#             result = text[start_idx:end_idx]
#             if result[-1] == "。":
#                 return result[:-1].strip()  # 提取并去除两端空白
#             else:
#                 return result.strip()
#         else:
#             return None  # 如果没有找到，则返回None
#     df['input'] = df['input'].apply(extract_request_response)

#     # 3. 获取task_description列
#     def extract_task(text):
#         # 查找"请求内容："和"响应内容："的索引位置
#         start_str = "攻击类型："
#         end_str = "；是否成功"
        
#         # 获取“请求内容”和“响应内容”之间的部分
#         start_idx = text.find(start_str) + len(start_str)
#         end_idx = text.find(end_str)
        
#         if start_idx != -1 and end_idx != -1:
#             return text[start_idx:end_idx].strip()  # 提取并去除两端空白
#         else:
#             return None  # 如果没有找到，则返回None
#     df["task_description"] = df['output'].apply(extract_task)
#     df['task_description'] = df['task_description'].replace(translate_task)

#     # 4. 删除output列
#     df = df.drop(columns=['output'])
#     print(df.shape)
#     df = df[df['input'].str.startswith(('POST', 'GET'))]
#     print(df.shape)
#     return df





# generator.dataset = process_generate(generator.dataset)
# print(generator.dataset.iloc[0,0])
# # print(generator.dataset.iloc[1,0])
# # print(generator.dataset.head())

# print(set(generator.dataset.iloc[:,-1].tolist()))



# for value in translate_task.values():
#     sample_df = generator.dataset[generator.dataset['task_description'] == value]
#     sample_df = sample_df.reset_index(drop=True)
#     # print(sample_df.head())
#     dataset = []
#     for i in range(sample_df.shape[0]):
#         task_data = generator.get_data("generate", sample_df["task_description"][i], sample_df["input"][i], sample_df["input"][i])
#         dataset.append(task_data)
#     dataset_df = pd.DataFrame(dataset)
#     generator.write_dataset_to_json(dataset_df, value +".json")


# dataset = []
# for i in range(generator.dataset.shape[0]):
#     task_data = generator.get_data("generate", generator.dataset["task_description"][i], generator.dataset["input"][i], generator.dataset["input"][i])
#     dataset.append(task_data)

# dataset_df = pd.DataFrame(dataset)
# print(dataset_df)
# generator.write_dataset_to_json(dataset_df, All_Generate_Path)


















# TODO: 流量告警解析任务
# generator = TaskDataGenerator()
# generator.read_dataset_from_json_2("/home/qj/paper2-TrafficMoE/dataset/analysis_task/analysis_demo.json")
# # generator.read_dataset_from_json_2("/home/qj/paper2-TrafficMoE/dataset_demo/analysis_task/ft-data-warn.json")


# def process_analysis(df):
#     """
#     解析DataFrame中的告警日志，将input字段中的攻击类型、载荷、请求内容和请求响应分离到单独的列中。

#     参数:
#     df (pd.DataFrame): 包含告警日志的DataFrame，需包含'input'列。

#     返回:
#     pd.DataFrame: 增加了'攻击类型'、'载荷'、'请求内容'和'请求响应'列的DataFrame。
#     """
    
#     # 定义解析函数
#     def extract_fields(input_text):
#         # 定位每个关键字的位置
#         attack_type_start = input_text.find("攻击类型:") + len("攻击类型:")
#         payload_start = input_text.find("载荷:") + len("载荷:")
#         request_content_start = input_text.find("请求内容:") + len("请求内容:")
#         response_content_start = input_text.find("请求响应:") + len("请求响应:")

#         # 根据位置提取每个字段的内容，判断如果下一项起始位置不存在（为 -1）则截取到结尾
#         attack_type = input_text[attack_type_start:payload_start - len("载荷:")].strip()
#         payload = input_text[payload_start:request_content_start - len("请求内容:")].strip()
#         request_content = input_text[request_content_start:response_content_start - len("请求响应:")].strip()
#         response_content = input_text[response_content_start:].strip()
        
#         # 结果字典
#         result = {
#             'attack_type': attack_type,
#             'payload': payload,
#             'request': request_content,
#             'response': response_content
#         }

#         return result
    
#     # 应用解析函数并创建新列
#     parsed_data = df['input'].apply(extract_fields)
#     df = pd.concat([df.drop(columns=['input']), parsed_data.apply(pd.Series)], axis=1)

    
#     return df

# generator.dataset = process_analysis(generator.dataset)
# # # print(generator.dataset.iloc[1,:])
# # generator.dataset["output"].to_json("/home/qj/paper2-TrafficMoE/src/T5_MoE/demo.json", force_ascii=False, orient="records", indent=4)
# # # print(1)

# # print(generator.dataset.columns)

# # print(set(generator.dataset.loc[:,"attack_type"].tolist()))


# attack_type_dict = {
#     '权限和控制': "Command and control", 
#     '数据窃取': "Data theft", 
#     '恶意软件': "Malware", 
#     '后门': "Backdoor", 
#     '僵尸木马': "Zombie Trojan", 
#     '挖矿': "Mine", 
#     '其他': "Other", 
#     '事件漏洞': "Event vulnerability", 
#     '扫描爆破': "Scanning explode"
# }


# generator.dataset["attack_type"] = generator.dataset["attack_type"].map(attack_type_dict)
# print(generator.dataset)


# # translator = GoogleTranslator(source='zh-CN', target='en')
# # generator.dataset['output_en'] = generator.dataset['output'].apply(lambda x: translator.translate(x))

# generator.dataset['input'] = 'attack_type: ' + generator.dataset['attack_type'] + '\n' + \
#               'request: ' + generator.dataset['request'] + '\n' + \
#               'response: ' + generator.dataset['response']


# print(generator.dataset["input"])

# dataset = []
# for i in range(generator.dataset.shape[0]):
#     task_data = generator.get_data(task="analysis", input=generator.dataset["input"][i], output=generator.dataset["output"][i]) 
#     dataset.append(task_data)

# dataset_df = pd.DataFrame(dataset)
# print(dataset_df)
# generator.write_dataset_to_json(dataset_df, os.path.join(analysis_path, "analysis.json"))

