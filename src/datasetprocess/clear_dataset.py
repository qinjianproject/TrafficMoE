import pandas as pd

df = pd.read_json("/home/qj/paper2-TrafficMoE/dataset/classification_task/VPN_Traffic_Classification/VPN_Traffic_Classification_test.json", lines=True)

print(df.loc[:,"input"].value_counts()[:20])