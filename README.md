```

    ___ _       _______    ____        __        ______      ____
   /   | |     / / ___/   / __ \____  / /__     / ____/___ _/ / /
  / /| | | /| / /\__ \   / /_/ / __ \/ / _ \   / /   / __ `/ / / 
 / ___ | |/ |/ /___/ /  / _, _/ /_/ / /  __/  / /___/ /_/ / / /  
/_/  |_|__/|__//____/  /_/ |_|\____/_/\___/   \____/\__,_/_/_/   
                                                                 
```
AWS Role Call is a Trust Polict Audit tool that reveals external access your AWS Account. 
It does this by grabbing all of the AssumeRole policies assocaited with the roles in your account. It then compares that list to two things: 
1. A community built list of know AWS account ids https://github.com/fwdcloudsec/known_aws_accounts
2. An optional custom file that you can provide that defines your known accounts

The result should show all of the AWS accounts that have access to roles in the environment and specify what vendor they belong to

## Usage

```
usage: aws-role-call.py [-h] [-p PROFILE] [-V] [-v] [-c CUSTOM_FILE] [-o {text,json,csv}] [-f OUTPUT_FILE]

AWS IAM Role Trust Policy Auditor

options:
  -h, --help            show this help message and exit
  -p PROFILE, --profile PROFILE
                        AWS CLI profile name
  -V, --superVerbose    moreVerbose
  -v, --verbose         verbose
  -c CUSTOM_FILE, --custom-file CUSTOM_FILE
                        Path to custom YAML file with known accounts
  -o {text,json,csv}, --output {text,json,csv}
                        Output format (default: text)
  -f OUTPUT_FILE, --output-file OUTPUT_FILE
                        Path to output file (default: stdout). For JSON format, use .json extension; for CSV, use .csv extension
```

## Examples

### Basic usage with text output (default)
```bash
python aws-role-call.py -p myprofile
```

### Export results to JSON file
```bash
python aws-role-call.py -p myprofile -o json -f results.json
```

### Export results to CSV file
```bash
python aws-role-call.py -p myprofile -o csv -f results.csv
```

### Use custom accounts file with JSON output
```bash
python aws-role-call.py -p myprofile -c my_accounts.yaml -o json -f results.json
```

### Verbose mode with CSV export
```bash
python aws-role-call.py -p myprofile -v -o csv -f results.csv
```



![Screenshot](screenshot.png)
