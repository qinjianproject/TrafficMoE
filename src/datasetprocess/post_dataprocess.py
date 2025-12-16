import pandas as pd

df = pd.read_json("/home/qj/paper2-TrafficMoE/dataset/classification_task/VPN_Traffic_Classification/VPN_Traffic_Classification.json", lines=True)

# print(df.loc[:,"input"].value_counts().index[:10])
print(df)


# target_content = "<|startpacket|>udp.payload: b'Beacon-v2|', data.data: b'Beacon-v2|'<|endpacket|>"

# # 遍历每一行，检查 startsession 到 endsession 之间的内容
# def filter_rows(row):
#     start_tag = "<|startsession|>"
#     end_tag = "<|endsession|>"
    
#     # 找到 <|startsession|> 和 <|endsession|> 之间的内容
#     start_idx = row.find(start_tag)
#     end_idx = row.find(end_tag)
    
#     # 判断是否找到了 startsession 和 endsession 标记
#     if start_idx != -1 and end_idx != -1:
#         # 获取 startsession 和 endsession 之间的内容
#         content_between = row[start_idx + len(start_tag):end_idx]
        
#         # 如果内容匹配 target_content，则删除这一行
#         if content_between == target_content:
#             return False  # 不保留这一行
#     return True  # 保留这一行

# # 过滤掉匹配的行
# df_filtered = df[df['input'].apply(filter_rows)]
# df = df_filtered.reset_index(drop=True)

# # 显示结果
# print(df)
# df.to_json("/home/qj/paper2-TrafficMoE/dataset/classification_task/VPN_Traffic_Classification/VPN_Traffic_Classification_test1.json", orient='records', lines=True)


# grouped = df.groupby('input')

# for name, group in grouped:
#     print(f"Group: {name}")
#     print(group)
#     print('-' * 40)

# 定义一个函数来处理每行数据
# def process_input(text):
#     # 查找 <|startsession|> 的位置
#     start_pos = text.find('<|startsession|>')
#     if start_pos != -1:
#         # 截取 <|startsession|> 后的部分（不包括 <|startsession|>）
#         return "<|startsession|>" + text[start_pos + len('<|startsession|>'):].strip()
#     return None  # 如果没有找到 <|startsession|>，返回 None


# # 应用函数处理 input 列
# df['input'] = df['input'].apply(process_input)

# # 删除 'input' 列中为 None 的行
# df = df.dropna(subset=['input'])
# df = df.reset_index(drop=True)

# df.to_json("/home/qj/paper2-TrafficMoE/dataset/classification_task/VPN_Traffic_Classification/VPN_Traffic_Classification_test2.json", orient='records', lines=True)
# print(df)





# # 定义一个函数来处理每行数据
# def extract_statistic(text):
#     start_tag = '<|startstatis|>'
#     end_tag = '<|endstatis|>'

#     start_idx = text.find(start_tag)
#     if start_idx == -1:
#         return None  # 没有找到 <|startstatis|> 标签，返回 None

#     end_idx = text.find(end_tag, start_idx)
#     if end_idx == -1:
#         return None  # 没有找到 <|endstatis|> 标签，返回 None

#     # 提取 <|startstatis|> 和 <|endstatis|> 之间的内容
#     return '<|startstatis|>' + text[start_idx + len(start_tag): end_idx] + '<|endstatis|>'

# # 应用函数到每一行
# df['input'] = df['input'].apply(extract_statistic)

# # 删除没有找到 <|startstatis|> 标签的行
# df = df.dropna(subset=['input'])
# df = df.reset_index(drop=True)
# print(df)
# df.to_json("/home/qj/paper2-TrafficMoE/dataset/classification_task/VPN_Traffic_Classification/VPN_Traffic_Classification_test2.json", orient='records', lines=True)





def extract_statistic(text):
    start_tag = '<|startstatis|>'
    end_tag = '<|endstatis|>'

    start_idx = text.find(start_tag)
    if start_idx == -1:
        return None  # 没有找到 <|startstatis|> 标签，返回 None

    end_idx = text.find(end_tag, start_idx)
    if end_idx == -1:
        return None  # 没有找到 <|endstatis|> 标签，返回 None

    # 提取 <|startstatis|> 和 <|endstatis|> 之间的内容
    return text

# 应用函数到每一行
df['input'] = df['input'].apply(extract_statistic)

# 删除没有找到 <|startstatis|> 标签的行
df = df.dropna(subset=['input'])
df = df.reset_index(drop=True)
print(df)
df.to_json("/home/qj/paper2-TrafficMoE/dataset/classification_task/VPN_Traffic_Classification/VPN_Traffic_Classification_test2.json", orient='records', lines=True)

