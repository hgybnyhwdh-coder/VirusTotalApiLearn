import requests 
import os
import time

url = "https://www.virustotal.com/api/v3/files"

API_Key = input("Enter API Key: ")
headers = {
    "accept": "application/json",
    "x-apikey": API_Key,
}



def Scan_File(file_path):
    with open(file_path, "rb") as f:    
        files = {"file" : f}
        response = requests.post(url, files=files, headers=headers)
    response.raise_for_status()
    analysis_id = response.json()["data"]["id"]
    return analysis_id


def Scan_path(directory):
    for root,dirs,files in os.walk(directory): 
        for file in files:
            file_path = os.path.join(root,file) 
            print(f"scanning: {file_path}")
            analysis_id = Scan_File(file_path)
            print("Analysis_id: ", analysis_id)

            report = GetFileReport(analysis_id)
            print(report)
        

def GetFileReport(analysis_id):
    url_report = f"https://www.virustotal.com/api/v3/analyses/{analysis_id}"
    while True:
        response = requests.get(url_report, headers=headers)
        response.raise_for_status()
        data = response.json()

        status = data["data"]["attributes"]["status"]
        if status == "completed":
            return data
        time.sleep(5)

def main():
    folder = input(r"Enter folder path: ")
    Scan_path(folder)

main()