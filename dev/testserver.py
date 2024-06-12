import http.server
import socketserver
import urllib.parse
import sys

if len(sys.argv) != 2:
   PORT = 9000
else:
   PORT = int(sys.argv[1])

class SimpleHTTPRequestHandler(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        self.handle_request()
    
    def do_POST(self):
        self.handle_request()
    
    def do_PUT(self):
        self.handle_request()
    
    def do_DELETE(self):
        self.handle_request()
    
    def handle_request(self):
        # Parse the URL
        parsed_path = urllib.parse.urlparse(self.path)
        query = urllib.parse.parse_qs(parsed_path.query)
        
        # Print request line
        print(f"{self.command} {self.path} {self.request_version}")
        
        # Print headers
        for name, value in sorted(self.headers.items()):
            print(f"{name}: {value}")
        
        # Read body if it's a POST/PUT request
        if self.command in ["POST", "PUT"]:
            content_length = int(self.headers.get('Content-Length', 0))
            body = self.rfile.read(content_length) if content_length else b''
            print(f"Body: {body.decode('utf-8')}")
        
        # Set response content and status code
        response_content = "Response content goes here"
        
        key = self.headers.get("API-KEY", "")
        if (key.endswith("-429")):
            status_code = 429
        elif (key.endswith("-500")):
            status_code = 500
        else:
            status_code = 200
        
        # Send response
        self.send_response(status_code)
        self.send_header("Content-Type", "text/plain")
        self.end_headers()
        self.wfile.write(response_content.encode('utf-8'))
        
        # Dump headers and body to response
        response = f"Request Line: {self.requestline}\n"
        response += f"Status Code:{status_code}\n"
        response += f"Headers:\n"
        for name, value in sorted(self.headers.items()):
            response += f"{name}: {value}\n"
        if self.command in ["POST", "PUT"]:
            response += f"Body: {body.decode('utf-8')}\n"
        
        # Send the full response
        self.wfile.write(response.encode('utf-8'))

# Create an object of the above class
handler = SimpleHTTPRequestHandler

# Create a TCP/IP socket server
with socketserver.TCPServer(("", PORT), handler) as httpd:
    print(f"Serving on port {PORT}")
    # Serve until interrupted
    httpd.serve_forever()
