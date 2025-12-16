import pandas as pd
from deep_translator import GoogleTranslator
import json

# 读取数据
data = pd.read_json("/home/qj/paper2-TrafficMoE/src/T5_MoE/demo.json")
data.columns = ["output"]

# 初始化翻译器

translator = GoogleTranslator(source='zh-CN', target='en')

# 输出文件路径
output_file = "/home/qj/paper2-TrafficMoE/src/T5_MoE/translated_demo.json"

print(len(data))

# 打开文件并翻译每一行
with open(output_file, 'w', encoding='utf-8') as f:
    f.write("[")  # 开始写入JSON列表

    for index, row in data.iterrows():
        # 假设该列的名称为 'output'，逐行翻译
        translated_text = translator.translate(row['output'])

        # 每次翻译一个句子后写入文件
        json.dump(translated_text, f, ensure_ascii=False, indent=4)

        # 如果不是最后一行，则在每行后添加逗号分隔
        if index < len(data) - 1:
            f.write(", ")
        print(index)

    f.write("]")  # 结束JSON列表

print(f"所有数据已翻译并保存到 {output_file}")





# 读取
# import pandas as pd
# import json

# # 读取JSON文件
# input_file = "/home/qj/paper2-TrafficMoE/src/T5_MoE/translated_demo.json"

# # 读取JSON文件并解析为列表
# with open(input_file, 'r', encoding='utf-8') as f:
#     data = json.load(f)

# # 将列表转换为DataFrame
# df = pd.DataFrame(data, columns=["translated_text"])

# print(df)