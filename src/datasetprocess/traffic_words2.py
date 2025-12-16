import subprocess
import json
from collections import OrderedDict
import os
import pandas as pd
from tqdm import tqdm
# tshark 4.4.2

MAX_PACKET_NUM = 10
MAX_BYTES_LENGTH = 100

string_features = [i.split('\t')[2] for i in open('ft_string.txt', 'r').readlines() if i!='\n' and i!=None]
bytes_features = [i.split('\t')[2] for i in open('ft_bytes.txt', 'r').readlines() if i!='\n' and i!=None]
black_list1 = ['x509af.subjectPublicKey', 'tls.handshake.random', 'tls.handshake.random.tree', 'tcp.flags.str', 'tcp.options', 
              'frame', 'eth', 'ip', "tcp",'pkcs1.modulus', 'x509ce.keyIdentifier', 'x509af.encrypted', 'tls.handshake.server_point', 
              'tls.handshake.sig', 'tcp.completeness.str', 'tcp.completeness.str', 'tls.handshake.random_bytes', 
              'tls.handshake.session_id', 'tls.handshake.certificate', 'x509af.serialNumber', 'x509ce.SubjectKeyIdentifier'
              'tls.handshake.client_point', 
              'ip.src_host', 'ip.host', 'ip.dst_host']

black_list2 = ['x509af.subjectPublicKey', 'tls.handshake.random', 'tls.handshake.random.tree', 'tcp.flags.str', 'tcp.options', 
              'frame', 'eth', 'ip', 'pkcs1.modulus', 'x509ce.keyIdentifier', 'x509af.encrypted', 'tls.handshake.server_point', 
              'tls.handshake.sig', 'tcp.completeness.str', 'tcp.completeness.str', 'tls.handshake.random_bytes', 
              'tls.handshake.session_id', 'tls.handshake.certificate', 'x509af.serialNumber', 'x509ce.SubjectKeyIdentifier'
              'tls.handshake.client_point', 
              'ip.src_host', 'ip.host', 'ip.dst_host']

def my_obj_pairs_hook (lst) :
    """json 重复项列表合并

    Args:
        lst (_type_): _description_

    Returns:
        _type_: _description_
    """
    result = {}
    count = {}
    for key, val in lst :
        if key in count:
            count[key] = 1 + count[key]
        else: 
            count[key] = 1
        if key in result :
            if count[key] > 2 :
                result[key].append(val)
            else :
                result[key] = [result[key], val]
        else :
            result[key] = val
    return result

def parse_tree(black_list, tree, parent=''):
    """json 树遍历  

    Args:
        tree (_type_): 根节点
        parent (str, optional): 父节点. Defaults to ''.

    Returns:
        _type_: 当前根节点所有特征值
    """
    features=[]
    for k, v in tree.items():
        if k not in black_list:
            if type(v)==str:
                if k in string_features:
                    if k in ['x509sat.uTF8String', 'x509af.utcTime']:
                        features.append(f'{parent}: {v}')
                    else:
                        features.append(f'{k}: {v}')
                elif k in bytes_features:
                    features.append(f"{k}: {bytes.fromhex(v.replace(':', ''))[:MAX_BYTES_LENGTH]}")
            elif type(v)==list:
                for i in v:
                    tmp_features = []
                    if type(i)==str:
                        if k in string_features:
                            tmp_features.append(f'{k}: {v}')
                        elif k in bytes_features:
                            tmp_features.append(f"{k}: {bytes.fromhex(i.replace(':', ''))[:MAX_BYTES_LENGTH]}")
                    else:
                        features.extend(parse_tree(black_list, i, v))
                    features.extend(tmp_features)
            else:
                features.extend(parse_tree(black_list, tree[k], k))
        
    return features

def build_packet_data(pcap_file, packet_feature="traffic words"):

    """获取数据包特征

    Returns:
        _type_: 数据包流（合并包）特征
    """    
    build_data = []
    
    if packet_feature == "traffic words":
        
        cmd = ['tshark', '-n', '-r', pcap_file]
        cmd.extend(['-Y', 'tcp or udp or icmp', '-c', str(MAX_PACKET_NUM)])
        cmd.extend(["-T", "json"])

        process = subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
        output, errors = process.communicate()

        # print(output)
        # print("-"*50)

        if errors:
            print(errors)
        
        tree = json.loads(output, object_pairs_hook=my_obj_pairs_hook)
        # print(len(tree))
        for i in tree:
            # print(len(i["_source"]["layers"]))
            # result = list(OrderedDict.fromkeys(parse_tree(black_list2, i['_source']['layers'])))
            # print(result)
            if len(i["_source"]["layers"]) > 4:
                result = list(OrderedDict.fromkeys(parse_tree(black_list1, i['_source']['layers'])))
            else:
                # print(i)
                result = list(OrderedDict.fromkeys(parse_tree(black_list2, i['_source']['layers'])))
                # print(result)
                flag = 0
                for j in result:
                    if "tcp.payload" in j:
                        result = [j]
                        flag = 1
                        break
                if flag == 0:
                    result = []
            if len(result) != 0:
                build_data.append('<|startpacket|>'+', '.join(result)+'<|endpacket|>')
        # lines = output.splitlines()
        # for line in lines:
        #     packet_data = []
        #     values = line.split("\t")

        #     for field, value in zip(fields, values):
        #         if value == "":
        #             continue
        #         if field in ["tcp.flags.str"]:
        #             """
        #             FT_STRING
        #             """
        #             value = value.encode("unicode_escape").decode("unicode_escape")
        #         if field in ["tcp.payload", "udp.payload", "data"]:
        #             """
        #             FT_BYTES
        #             """
        #             value = str(bytes.fromhex(value[:200] if len(value) > 200 else value))
        #         packet_data.append(field + ": " + value)
        #     packet_data = '<|padding|>'.join(packet_data)
        #     build_data.append('<|startpacket|>' + packet_data + '<|endpacket|>')
    
    # return build_data
    
    return "<|startsession|>" + "".join(build_data) + "<|endsession|>"

if __name__=='__main__':
    # print(build_packet_data('/home/qj/paper2-TrafficMoE/dataset_demo/classification_task/Malware/amadey_1.pcap.TCP_192-168-100-196_49245_193-233-132-56_80.pcap'))
    # print(build_packet_data("/home/qj/paper2-TrafficMoE/dataset_demo/classification_task/Web/Backdoor_1.pcap.TCP_3-212-205-83_443_192-168-137-228_44654.pcap"))
    # print(build_packet_data("/home/qj/paper2-TrafficMoE/dataset_demo/classification_task/Web/Backdoor_1.pcap.TCP_51-145-143-28_443_192-168-137-58_58977.pcap"))
    # tmp_result = build_packet_data("/home/qj/paper2-TrafficMoE/dataset_demo/classification_task/Web/SqlInjection_1.pcap.TCP_157-249-81-141_80_192-168-137-41_53625.pcap")
    # print(tmp_result)


    path = "/home/qj/paper2-TrafficMoE/dataset_demo/classification_task/malware_traffic"
    pcap_dir_list = [os.path.join(path, f) for f in os.listdir(path) if os.path.isdir(os.path.join(path, f))]
    df = pd.DataFrame(columns=["instruction", "output"])

    for pcap_dir in pcap_dir_list:
        pcap_file_path_list = [os.path.join(pcap_dir, f) for f in os.listdir(pcap_dir) if os.path.isfile(os.path.join(pcap_dir, f))]
        print(len(pcap_file_path_list))

        label = os.path.basename(pcap_dir)
        print(label)
        
        for pcap_file in tqdm(pcap_file_path_list):
            print(pcap_file)
            tmp_result = build_packet_data(pcap_file)
            print(tmp_result)
            if tmp_result != "<|startsession|><|endsession|>":
                tmp_df = pd.DataFrame({"instruction": [tmp_result], "output": [label]})
                df = pd.concat([df, tmp_df], ignore_index=True)

    df = df.sample(frac=1).reset_index(drop=True)
    print(df.shape)
    df.to_json("/home/qj/paper2-TrafficMoE/dataset_demo/classification_task/malware_traffic.json", orient='records', lines=True)
