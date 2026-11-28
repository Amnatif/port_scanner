<h1>Port Scanner</h1>
<h4>A fast, multi-threaded port analyzer that allows users to identify open ports and associated services on a target host. 
The scanner attempts TCP connections on a target host and reports whether each port is open or closed. 
On top of that, open ports can also be identified when enabled. </h4>
<h2>Features </h2>
<ul>
  <li>TCP Port Scanning</li>
  <li>Individual and Multi-Port Scanning</li>
  <li>Multi-Threaded Scanning</li>
  <li>Multi-Port Scanning </li>
  <li>Custom Target and Port List Input</li>
  <li>IPv4 and IPv6 Addressing</li>
  <li>Timeout Configuration</li>
  <li>Open/Closed Port Detection and Configuration</li>
  <li>Banner Grabbing</li>
  <li>Service Detection</li>
  <li>CLI Argument Handling</li>
  <li>Scan Statistics and Execution Timing Metrics Displayed </li>
  <li>Configurable Thread Count</li>
  <li>Configurable Socket Timeout</li>
  <li>Rapid Parallel Scans </li>
  <li>User-Friendly Terminal Output</li>
  <li>Input Validation</li>
  <li>Error Handling</li>
</ul>
<h2>Example Terminal Usage</h2>
<table>
    <tr>
        <td>Scan Common Ports</td>
        <td>python main.py -H scanme.nmap.org</td>
    </tr>
    <tr>
        <td>Scan a Single Port</td>
        <td>python main.py -H scanme.nmap.org -p 22 --authorized</td>
    </tr>
    <tr>
        <td>Scan a Port Range</td>
        <td>python main.py -H scanme.nmap.org -p 20-100 --authorized</td>
    </tr>
    <tr>
        <td>Scan Multiple Ports</td>
        <td>python main.py -H scanme.nmap.org -p 22,80,443,8080 --authorized</td>
    </tr>  
    <tr>
        <td>Invalid Port Example</td>
        <td>python main.py -H scanme.nmap.org -p 70000</td>
    </tr> 
    <tr>
        <td>Invalid Input Example</td>
        <td>python main.py -H scanme.nmap.org -p abc</td>
    </tr>   
</table>

<h2>Command-Line Arguments </h2>
<table>
    <tr>
        <th>Argument</th>
        <th>Description</th>
    </tr>
    <tr>
        <td>-H</td>
        <td>Target Hostname or IP</td>
    </tr>
    <tr>
        <td>-p</td>
        <td>Ports to Scan</td>
    </tr>
    <tr>
        <td>-t</td>
        <td>Number of Threads</td>
    </tr>
    <tr>
        <td>-T</td>
        <td>Socket Timeout</td>
    </tr>
    <tr>
        <td>-b</td>
        <td>Enable Banner Grabbing</td>
    </tr>
    <tr>
        <td>-o</td>
        <td>Save Results to Text File</td>
    </tr> 
    <tr>
        <td>--json</td>
        <td>Save Results to JSON File</td>
    </tr>  
    <tr>
        <td>--authorized</td>
        <td>Confirmation for Authorization</td>
    </tr> 

</table>

<h2>Technologies Used</h2>
<ul>
  <li>Python</li>
</ul>

<h2>Ethical Notice </h2>
<h5>This tool is strictly intended for educational purposes only. Do NOT scan networks, servers, or devices without explicit permission. 
The author assumes no responsibility for misuse of this software. </h5>


<h2>Author </h2>
<h4>Name: Amna Atif</h4>
<h4>GitHub: <a href="https://github.com/Amnatif">@Amnatif</a> </h4>
