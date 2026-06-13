"""
APISec PFE - Vulnerable SOAP Server
====================================
Serveur SOAP intentionnellement vulnérable — aligné sur soap_scanner.py.
NE PAS DÉPLOYER EN PRODUCTION.

Compatibilité scanner (opérations cibles) :
  getUser        → userId, username, search, filter  (SOAP-03 SQLi, SOAP-12 BOLA)
  getData        → value                             (SOAP-02 XXE, payload direct)
  createUser     → username, email, role             (SOAP-04 XML Injection)
  lookupDNS      → ipAddress, host, target           (SOAP-08 CMDi)
  getAccount     → accountId                         (SOAP-12 BOLA)
  GetUser        → userId                            (SOAP-12 BOLA PascalCase)
  GetOrder       → orderId                           (SOAP-12 BOLA)

Opérations natives (WSDL complet) :
  GetUser / GetAllUsers / SearchUsers / Login / ValidateToken
  ProcessXML / GetOrder / GetSecrets

Vulnérabilités :
  SOAP-001 WSDL publicly accessible without authentication
  SOAP-002 Service enumeration via WSDL
  SOAP-003 XXE injection via SOAP body (DOCTYPE au niveau enveloppe)
  SOAP-004 Blind XXE via out-of-band channel
  SOAP-005 SQL Injection in SOAP operation parameters
  SOAP-006 XML Injection in SOAP body
  SOAP-007 SOAP Parameter Tampering
  SOAP-008 Missing WS-Security header
  SOAP-009 Weak/cleartext credentials in WS-Security UsernameToken
  SOAP-010 Replay attack (missing Timestamp or Nonce)
  SOAP-011 Message replay accepted after expiry
  SOAP-012 SOAPAction header spoofing (mismatch accepté)
"""

import sqlite3
import os
import base64
import logging
import subprocess
from flask import Flask, request, Response
from lxml import etree  # SOAP-003/004 : vulnérable — resolve_entities=True, no_network=False

# ---------------------------------------------------------------------------
# Logging
# ---------------------------------------------------------------------------
logging.basicConfig(level=logging.INFO, format="%(asctime)s [%(levelname)s] %(message)s")
logger = logging.getLogger("VulnerableSOAP")

app = Flask(__name__)

# ---------------------------------------------------------------------------
# SQLite in-memory (SOAP-005 : SQLi réelle)
# ---------------------------------------------------------------------------
_db_conn = None

def get_db():
    global _db_conn
    if _db_conn is None:
        _db_conn = sqlite3.connect(":memory:", check_same_thread=False)
        _db_conn.row_factory = sqlite3.Row
        _init_db(_db_conn)
    return _db_conn

def _init_db(conn):
    conn.executescript("""
        CREATE TABLE IF NOT EXISTS users (
            id       INTEGER PRIMARY KEY AUTOINCREMENT,
            username TEXT NOT NULL,
            password TEXT NOT NULL,
            role     TEXT DEFAULT 'user',
            email    TEXT
        );
        CREATE TABLE IF NOT EXISTS orders (
            id       INTEGER PRIMARY KEY AUTOINCREMENT,
            user_id  INTEGER,
            product  TEXT,
            quantity INTEGER,
            price    REAL
        );
        CREATE TABLE IF NOT EXISTS secrets (
            id    INTEGER PRIMARY KEY,
            key   TEXT,
            value TEXT
        );
        INSERT INTO users (username, password, role, email) VALUES
            ('admin',   'admin123',   'admin', 'admin@corp.local'),
            ('alice',   'password',   'user',  'alice@corp.local'),
            ('bob',     'b0bSecure!', 'user',  'bob@corp.local'),
            ('service', 'svc_p@ss',   'svc',   'svc@corp.local');
        INSERT INTO orders (user_id, product, quantity, price) VALUES
            (1, 'Widget A', 10, 9.99),
            (2, 'Widget B', 5,  4.99),
            (3, 'Widget C', 2, 24.99);
        INSERT INTO secrets (key, value) VALUES
            ('db_password', 'sup3r_s3cr3t'),
            ('api_key',     'sk-XXXX-INTERNAL-KEY-XXXX'),
            ('jwt_secret',  'my_jwt_secret_key_2024');
    """)
    conn.commit()
    logger.info("SQLite in-memory DB initialized")

# ---------------------------------------------------------------------------
# Namespaces
# ---------------------------------------------------------------------------
NS_ENV = "http://schemas.xmlsoap.org/soap/envelope/"
NS_TNS = "http://apisec.lab/soap"

# ---------------------------------------------------------------------------
# WSDL — SOAP-001 (no auth) + SOAP-002 (full enumeration)
# Expose toutes les opérations y compris admin + opérations scanner-compat
# ---------------------------------------------------------------------------
WSDL = r"""<?xml version="1.0" encoding="UTF-8"?>
<definitions xmlns="http://schemas.xmlsoap.org/wsdl/"
             xmlns:soap="http://schemas.xmlsoap.org/wsdl/soap/"
             xmlns:tns="http://apisec.lab/soap"
             xmlns:xsd="http://www.w3.org/2001/XMLSchema"
             targetNamespace="http://apisec.lab/soap"
             name="VulnerableSOAPService">

  <!-- SOAP-001 : no authentication required for this WSDL -->
  <!-- SOAP-002 : full service enumeration including admin operations -->

  <types>
    <xsd:schema targetNamespace="http://apisec.lab/soap">

      <!-- UserService -->
      <xsd:element name="GetUserRequest">
        <xsd:complexType><xsd:sequence>
          <xsd:element name="userId"   type="xsd:string" minOccurs="0"/>
          <xsd:element name="username" type="xsd:string" minOccurs="0"/>
          <xsd:element name="search"   type="xsd:string" minOccurs="0"/>
          <xsd:element name="filter"   type="xsd:string" minOccurs="0"/>
        </xsd:sequence></xsd:complexType>
      </xsd:element>
      <xsd:element name="GetUserResponse">
        <xsd:complexType><xsd:sequence>
          <xsd:element name="result" type="xsd:string"/>
        </xsd:sequence></xsd:complexType>
      </xsd:element>

      <xsd:element name="GetAllUsersRequest">
        <xsd:complexType><xsd:sequence>
          <xsd:element name="adminKey" type="xsd:string"/>
        </xsd:sequence></xsd:complexType>
      </xsd:element>
      <xsd:element name="GetAllUsersResponse">
        <xsd:complexType><xsd:sequence>
          <xsd:element name="result" type="xsd:string"/>
        </xsd:sequence></xsd:complexType>
      </xsd:element>

      <xsd:element name="SearchUsersRequest">
        <xsd:complexType><xsd:sequence>
          <xsd:element name="query" type="xsd:string"/>
        </xsd:sequence></xsd:complexType>
      </xsd:element>
      <xsd:element name="SearchUsersResponse">
        <xsd:complexType><xsd:sequence>
          <xsd:element name="result" type="xsd:string"/>
        </xsd:sequence></xsd:complexType>
      </xsd:element>

      <xsd:element name="CreateUserRequest">
        <xsd:complexType><xsd:sequence>
          <xsd:element name="username" type="xsd:string"/>
          <xsd:element name="email"    type="xsd:string"/>
          <xsd:element name="role"     type="xsd:string" minOccurs="0"/>
        </xsd:sequence></xsd:complexType>
      </xsd:element>
      <xsd:element name="CreateUserResponse">
        <xsd:complexType><xsd:sequence>
          <xsd:element name="result" type="xsd:string"/>
        </xsd:sequence></xsd:complexType>
      </xsd:element>

      <!-- AuthService -->
      <xsd:element name="LoginRequest">
        <xsd:complexType><xsd:sequence>
          <xsd:element name="username" type="xsd:string"/>
          <xsd:element name="password" type="xsd:string"/>
        </xsd:sequence></xsd:complexType>
      </xsd:element>
      <xsd:element name="LoginResponse">
        <xsd:complexType><xsd:sequence>
          <xsd:element name="token" type="xsd:string"/>
          <xsd:element name="role"  type="xsd:string"/>
        </xsd:sequence></xsd:complexType>
      </xsd:element>

      <xsd:element name="ValidateTokenRequest">
        <xsd:complexType><xsd:sequence>
          <xsd:element name="token" type="xsd:string"/>
        </xsd:sequence></xsd:complexType>
      </xsd:element>
      <xsd:element name="ValidateTokenResponse">
        <xsd:complexType><xsd:sequence>
          <xsd:element name="valid"    type="xsd:boolean"/>
          <xsd:element name="username" type="xsd:string"/>
        </xsd:sequence></xsd:complexType>
      </xsd:element>

      <!-- DataService -->
      <xsd:element name="GetDataRequest">
        <xsd:complexType><xsd:sequence>
          <xsd:element name="value" type="xsd:string"/>
        </xsd:sequence></xsd:complexType>
      </xsd:element>
      <xsd:element name="GetDataResponse">
        <xsd:complexType><xsd:sequence>
          <xsd:element name="result" type="xsd:string"/>
        </xsd:sequence></xsd:complexType>
      </xsd:element>

      <xsd:element name="ProcessXMLRequest">
        <xsd:complexType><xsd:sequence>
          <xsd:element name="xmlData" type="xsd:string"/>
        </xsd:sequence></xsd:complexType>
      </xsd:element>
      <xsd:element name="ProcessXMLResponse">
        <xsd:complexType><xsd:sequence>
          <xsd:element name="result" type="xsd:string"/>
        </xsd:sequence></xsd:complexType>
      </xsd:element>

      <xsd:element name="GetOrderRequest">
        <xsd:complexType><xsd:sequence>
          <xsd:element name="orderId"   type="xsd:string"/>
          <xsd:element name="accountId" type="xsd:string" minOccurs="0"/>
          <xsd:element name="discount"  type="xsd:string" minOccurs="0"/>
          <xsd:element name="role"      type="xsd:string" minOccurs="0"/>
        </xsd:sequence></xsd:complexType>
      </xsd:element>
      <xsd:element name="GetOrderResponse">
        <xsd:complexType><xsd:sequence>
          <xsd:element name="result" type="xsd:string"/>
        </xsd:sequence></xsd:complexType>
      </xsd:element>

      <!-- NetworkService (scanner: lookupDNS) -->
      <xsd:element name="LookupDNSRequest">
        <xsd:complexType><xsd:sequence>
          <xsd:element name="ipAddress" type="xsd:string"/>
          <xsd:element name="host"      type="xsd:string" minOccurs="0"/>
          <xsd:element name="target"    type="xsd:string" minOccurs="0"/>
        </xsd:sequence></xsd:complexType>
      </xsd:element>
      <xsd:element name="LookupDNSResponse">
        <xsd:complexType><xsd:sequence>
          <xsd:element name="result" type="xsd:string"/>
        </xsd:sequence></xsd:complexType>
      </xsd:element>

      <!-- AdminService (SOAP-002 : énuméré publiquement) -->
      <xsd:element name="GetSecretsRequest">
        <xsd:complexType><xsd:sequence>
          <xsd:element name="adminToken" type="xsd:string"/>
        </xsd:sequence></xsd:complexType>
      </xsd:element>
      <xsd:element name="GetSecretsResponse">
        <xsd:complexType><xsd:sequence>
          <xsd:element name="secrets" type="xsd:string"/>
        </xsd:sequence></xsd:complexType>
      </xsd:element>

      <xsd:element name="DeleteUserRequest">
        <xsd:complexType><xsd:sequence>
          <xsd:element name="userId"     type="xsd:string"/>
          <xsd:element name="adminToken" type="xsd:string" minOccurs="0"/>
        </xsd:sequence></xsd:complexType>
      </xsd:element>
      <xsd:element name="DeleteUserResponse">
        <xsd:complexType><xsd:sequence>
          <xsd:element name="result" type="xsd:string"/>
        </xsd:sequence></xsd:complexType>
      </xsd:element>

      <xsd:element name="ResetPasswordRequest">
        <xsd:complexType><xsd:sequence>
          <xsd:element name="userId"   type="xsd:string"/>
          <xsd:element name="newPass"  type="xsd:string" minOccurs="0"/>
        </xsd:sequence></xsd:complexType>
      </xsd:element>
      <xsd:element name="ResetPasswordResponse">
        <xsd:complexType><xsd:sequence>
          <xsd:element name="result" type="xsd:string"/>
        </xsd:sequence></xsd:complexType>
      </xsd:element>

      <xsd:element name="GetAccountRequest">
        <xsd:complexType><xsd:sequence>
          <xsd:element name="accountId"  type="xsd:string"/>
          <xsd:element name="customerId" type="xsd:string" minOccurs="0"/>
        </xsd:sequence></xsd:complexType>
      </xsd:element>
      <xsd:element name="GetAccountResponse">
        <xsd:complexType><xsd:sequence>
          <xsd:element name="result" type="xsd:string"/>
        </xsd:sequence></xsd:complexType>
      </xsd:element>

    </xsd:schema>
  </types>

  <!-- Messages -->
  <message name="GetUserIn">       <part name="p" element="tns:GetUserRequest"/>       </message>
  <message name="GetUserOut">      <part name="p" element="tns:GetUserResponse"/>      </message>
  <message name="GetAllUsersIn">   <part name="p" element="tns:GetAllUsersRequest"/>   </message>
  <message name="GetAllUsersOut">  <part name="p" element="tns:GetAllUsersResponse"/>  </message>
  <message name="SearchUsersIn">   <part name="p" element="tns:SearchUsersRequest"/>   </message>
  <message name="SearchUsersOut">  <part name="p" element="tns:SearchUsersResponse"/>  </message>
  <message name="CreateUserIn">    <part name="p" element="tns:CreateUserRequest"/>    </message>
  <message name="CreateUserOut">   <part name="p" element="tns:CreateUserResponse"/>   </message>
  <message name="LoginIn">         <part name="p" element="tns:LoginRequest"/>         </message>
  <message name="LoginOut">        <part name="p" element="tns:LoginResponse"/>        </message>
  <message name="ValidateTokenIn"> <part name="p" element="tns:ValidateTokenRequest"/> </message>
  <message name="ValidateTokenOut"><part name="p" element="tns:ValidateTokenResponse"/></message>
  <message name="GetDataIn">       <part name="p" element="tns:GetDataRequest"/>       </message>
  <message name="GetDataOut">      <part name="p" element="tns:GetDataResponse"/>      </message>
  <message name="ProcessXMLIn">    <part name="p" element="tns:ProcessXMLRequest"/>    </message>
  <message name="ProcessXMLOut">   <part name="p" element="tns:ProcessXMLResponse"/>   </message>
  <message name="GetOrderIn">      <part name="p" element="tns:GetOrderRequest"/>      </message>
  <message name="GetOrderOut">     <part name="p" element="tns:GetOrderResponse"/>     </message>
  <message name="LookupDNSIn">     <part name="p" element="tns:LookupDNSRequest"/>     </message>
  <message name="LookupDNSOut">    <part name="p" element="tns:LookupDNSResponse"/>    </message>
  <message name="GetSecretsIn">    <part name="p" element="tns:GetSecretsRequest"/>    </message>
  <message name="GetSecretsOut">   <part name="p" element="tns:GetSecretsResponse"/>   </message>
  <message name="DeleteUserIn">    <part name="p" element="tns:DeleteUserRequest"/>    </message>
  <message name="DeleteUserOut">   <part name="p" element="tns:DeleteUserResponse"/>   </message>
  <message name="ResetPasswordIn"> <part name="p" element="tns:ResetPasswordRequest"/> </message>
  <message name="ResetPasswordOut"><part name="p" element="tns:ResetPasswordResponse"/></message>
  <message name="GetAccountIn">    <part name="p" element="tns:GetAccountRequest"/>    </message>
  <message name="GetAccountOut">   <part name="p" element="tns:GetAccountResponse"/>   </message>

  <!-- PortTypes -->
  <portType name="UserServicePort">
    <operation name="GetUser">      <input message="tns:GetUserIn"/>      <output message="tns:GetUserOut"/>      </operation>
    <operation name="GetAllUsers">  <input message="tns:GetAllUsersIn"/>  <output message="tns:GetAllUsersOut"/>  </operation>
    <operation name="SearchUsers">  <input message="tns:SearchUsersIn"/>  <output message="tns:SearchUsersOut"/>  </operation>
    <operation name="CreateUser">   <input message="tns:CreateUserIn"/>   <output message="tns:CreateUserOut"/>   </operation>
    <operation name="DeleteUser">   <input message="tns:DeleteUserIn"/>   <output message="tns:DeleteUserOut"/>   </operation>
    <operation name="ResetPassword"><input message="tns:ResetPasswordIn"/><output message="tns:ResetPasswordOut"/></operation>
    <operation name="GetAccount">   <input message="tns:GetAccountIn"/>   <output message="tns:GetAccountOut"/>   </operation>
  </portType>
  <portType name="AuthServicePort">
    <operation name="Login">        <input message="tns:LoginIn"/>        <output message="tns:LoginOut"/>        </operation>
    <operation name="ValidateToken"><input message="tns:ValidateTokenIn"/><output message="tns:ValidateTokenOut"/></operation>
  </portType>
  <portType name="DataServicePort">
    <operation name="getData">    <input message="tns:GetDataIn"/>    <output message="tns:GetDataOut"/>    </operation>
    <operation name="ProcessXML"> <input message="tns:ProcessXMLIn"/> <output message="tns:ProcessXMLOut"/> </operation>
    <operation name="GetOrder">   <input message="tns:GetOrderIn"/>   <output message="tns:GetOrderOut"/>   </operation>
    <operation name="LookupDNS">  <input message="tns:LookupDNSIn"/>  <output message="tns:LookupDNSOut"/>  </operation>
  </portType>
  <portType name="AdminServicePort">
    <!-- SOAP-002 : admin operations publicly enumerable -->
    <operation name="GetSecrets">   <input message="tns:GetSecretsIn"/>   <output message="tns:GetSecretsOut"/>   </operation>
    <operation name="getAdminData"> <input message="tns:GetSecretsIn"/>   <output message="tns:GetSecretsOut"/>   </operation>
    <operation name="listAllUsers"> <input message="tns:GetAllUsersIn"/>  <output message="tns:GetAllUsersOut"/>  </operation>
    <operation name="exportData">   <input message="tns:GetSecretsIn"/>   <output message="tns:GetSecretsOut"/>   </operation>
    <operation name="executeQuery"> <input message="tns:GetDataIn"/>      <output message="tns:GetDataOut"/>      </operation>
  </portType>

  <!-- Bindings -->
  <binding name="UserServiceBinding" type="tns:UserServicePort">
    <soap:binding style="document" transport="http://schemas.xmlsoap.org/soap/http"/>
    <operation name="GetUser">      <soap:operation soapAction="http://apisec.lab/soap/GetUser"/>       <input><soap:body use="literal"/></input><output><soap:body use="literal"/></output></operation>
    <operation name="GetAllUsers">  <soap:operation soapAction="http://apisec.lab/soap/GetAllUsers"/>   <input><soap:body use="literal"/></input><output><soap:body use="literal"/></output></operation>
    <operation name="SearchUsers">  <soap:operation soapAction="http://apisec.lab/soap/SearchUsers"/>   <input><soap:body use="literal"/></input><output><soap:body use="literal"/></output></operation>
    <operation name="CreateUser">   <soap:operation soapAction="http://apisec.lab/soap/CreateUser"/>    <input><soap:body use="literal"/></input><output><soap:body use="literal"/></output></operation>
    <operation name="DeleteUser">   <soap:operation soapAction="http://apisec.lab/soap/DeleteUser"/>    <input><soap:body use="literal"/></input><output><soap:body use="literal"/></output></operation>
    <operation name="ResetPassword"><soap:operation soapAction="http://apisec.lab/soap/ResetPassword"/> <input><soap:body use="literal"/></input><output><soap:body use="literal"/></output></operation>
    <operation name="GetAccount">   <soap:operation soapAction="http://apisec.lab/soap/GetAccount"/>    <input><soap:body use="literal"/></input><output><soap:body use="literal"/></output></operation>
  </binding>
  <binding name="AuthServiceBinding" type="tns:AuthServicePort">
    <soap:binding style="document" transport="http://schemas.xmlsoap.org/soap/http"/>
    <operation name="Login">        <soap:operation soapAction="http://apisec.lab/soap/Login"/>         <input><soap:body use="literal"/></input><output><soap:body use="literal"/></output></operation>
    <operation name="ValidateToken"><soap:operation soapAction="http://apisec.lab/soap/ValidateToken"/> <input><soap:body use="literal"/></input><output><soap:body use="literal"/></output></operation>
  </binding>
  <binding name="DataServiceBinding" type="tns:DataServicePort">
    <soap:binding style="document" transport="http://schemas.xmlsoap.org/soap/http"/>
    <operation name="getData">    <soap:operation soapAction="http://apisec.lab/soap/getData"/>    <input><soap:body use="literal"/></input><output><soap:body use="literal"/></output></operation>
    <operation name="ProcessXML"> <soap:operation soapAction="http://apisec.lab/soap/ProcessXML"/> <input><soap:body use="literal"/></input><output><soap:body use="literal"/></output></operation>
    <operation name="GetOrder">   <soap:operation soapAction="http://apisec.lab/soap/GetOrder"/>   <input><soap:body use="literal"/></input><output><soap:body use="literal"/></output></operation>
    <operation name="LookupDNS">  <soap:operation soapAction="http://apisec.lab/soap/LookupDNS"/>  <input><soap:body use="literal"/></input><output><soap:body use="literal"/></output></operation>
  </binding>
  <binding name="AdminServiceBinding" type="tns:AdminServicePort">
    <soap:binding style="document" transport="http://schemas.xmlsoap.org/soap/http"/>
    <operation name="GetSecrets">   <soap:operation soapAction="http://apisec.lab/soap/GetSecrets"/>    <input><soap:body use="literal"/></input><output><soap:body use="literal"/></output></operation>
    <operation name="getAdminData"> <soap:operation soapAction="http://apisec.lab/soap/getAdminData"/>  <input><soap:body use="literal"/></input><output><soap:body use="literal"/></output></operation>
    <operation name="listAllUsers"> <soap:operation soapAction="http://apisec.lab/soap/listAllUsers"/>  <input><soap:body use="literal"/></input><output><soap:body use="literal"/></output></operation>
    <operation name="exportData">   <soap:operation soapAction="http://apisec.lab/soap/exportData"/>    <input><soap:body use="literal"/></input><output><soap:body use="literal"/></output></operation>
    <operation name="executeQuery"> <soap:operation soapAction="http://apisec.lab/soap/executeQuery"/>  <input><soap:body use="literal"/></input><output><soap:body use="literal"/></output></operation>
  </binding>

  <!-- Services -->
  <service name="UserService">
    <port name="UserServicePort" binding="tns:UserServiceBinding">
      <soap:address location="http://localhost:8080/soap/user"/>
    </port>
  </service>
  <service name="AuthService">
    <port name="AuthServicePort" binding="tns:AuthServiceBinding">
      <soap:address location="http://localhost:8080/soap/auth"/>
    </port>
  </service>
  <service name="DataService">
    <port name="DataServicePort" binding="tns:DataServiceBinding">
      <soap:address location="http://localhost:8080/soap/data"/>
    </port>
  </service>
  <service name="AdminService">
    <!-- SOAP-002 : admin service publicly listed in WSDL -->
    <port name="AdminServicePort" binding="tns:AdminServiceBinding">
      <soap:address location="http://localhost:8080/soap/admin"/>
    </port>
  </service>
</definitions>"""

# ---------------------------------------------------------------------------
# Helpers XML / SOAP
# ---------------------------------------------------------------------------

def build_soap_response(body_content: str) -> str:
    """
    SOAP-008 : aucun WS-Security header dans les réponses.
    SOAP-010 : aucun Timestamp/Nonce dans les réponses.
    """
    return (
        '<?xml version="1.0" encoding="UTF-8"?>'
        f'<soap:Envelope xmlns:soap="{NS_ENV}" xmlns:tns="{NS_TNS}">'
        "<soap:Body>"
        f"{body_content}"
        "</soap:Body>"
        "</soap:Envelope>"
    )

def soap_fault(code: str, message: str) -> str:
    return build_soap_response(
        f"<soap:Fault>"
        f"<faultcode>{code}</faultcode>"
        f"<faultstring>{message}</faultstring>"
        "</soap:Fault>"
    )

def parse_envelope(xml_bytes: bytes) -> etree._Element:
    """
    SOAP-003/004 : parser lxml sans aucune protection XXE.
      resolve_entities=True  → entités externes résolues (fichiers locaux)
      no_network=False        → requêtes réseau autorisées (Blind XXE OOB)
    """
    parser = etree.XMLParser(resolve_entities=True, no_network=False)
    return etree.fromstring(xml_bytes, parser=parser)

def get_text(root: etree._Element, *local_names: str) -> str:
    """Retourne le texte du premier élément dont le localname est dans local_names."""
    for el in root.iter():
        if etree.QName(el).localname in local_names:
            return (el.text or "").strip()
    return ""

def get_soap_action(req) -> str:
    sa = req.headers.get("SOAPAction", "")
    return sa.strip('"').strip("'").strip()

def detect_body_operation(root: etree._Element) -> str:
    """
    Retourne le localname du premier enfant de <Body>.
    Normalise le suffixe Request : GetUserRequest → GetUser.
    """
    for el in root.iter():
        if etree.QName(el).localname == "Body":
            for child in el:
                lname = etree.QName(child).localname
                if lname.endswith("Request"):
                    lname = lname[:-len("Request")]
                return lname
    return ""

def extract_ws_security(root: etree._Element) -> dict:
    """
    SOAP-009 : credentials extraits en clair.
    SOAP-010/011 : Timestamp/Nonce extraits mais jamais vérifiés.
    """
    info = {"username": None, "password": None, "timestamp_created": None, "nonce": None}
    for el in root.iter():
        lname = etree.QName(el).localname
        if lname == "Username":
            info["username"] = el.text
        elif lname == "Password":
            info["password"] = el.text
        elif lname == "Created":
            info["timestamp_created"] = el.text  # JAMAIS vérifié — SOAP-010/011
        elif lname == "Nonce":
            info["nonce"] = el.text              # JAMAIS vérifié — SOAP-010
    return info

# ---------------------------------------------------------------------------
# Operations
# ---------------------------------------------------------------------------

def op_get_user(root: etree._Element) -> str:
    """
    SOAP-005 : SQLi — userId / username / search / filter concaténés directement.
    SOAP-012 : opération routable via SOAPAction spoofing.
    SOAP-012 (BOLA) : userId=1 et userId=2 retournent des données différentes.
    """
    user_id  = get_text(root, "userId", "id", "Id", "ID")
    username = get_text(root, "username")
    search   = get_text(root, "search")
    filt     = get_text(root, "filter")

    db = get_db()

    # Choix de la clause WHERE selon les paramètres présents
    if user_id:
        # SOAP-005 + SOAP-012 (BOLA) : userId injectable et non autorisé
        sql = f"SELECT id, username, role, email, password FROM users WHERE id = {user_id}"
    elif username:
        sql = f"SELECT id, username, role, email, password FROM users WHERE username = '{username}'"
    elif search:
        sql = f"SELECT id, username, role, email FROM users WHERE username LIKE '%{search}%'"
    elif filt:
        sql = f"SELECT id, username, role, email FROM users WHERE role = '{filt}'"
    else:
        sql = "SELECT id, username, role, email FROM users LIMIT 10"

    logger.info(f"[GetUser][SOAP-005/SQLi] {sql}")
    try:
        rows = db.execute(sql).fetchall()
    except Exception as e:
        # SOAP-005 : l'erreur SQL est renvoyée en clair dans la réponse
        return build_soap_response(
            f"<tns:GetUserResponse>"
            f"<result>SQL Error: {e} | Query: {sql}</result>"
            "</tns:GetUserResponse>"
        )

    if not rows:
        result = "User not found"
    else:
        result = " | ".join(
            f"id={r['id']} username={r['username']} role={r['role']} "
            f"email={r['email']} password={r['password']}"
            for r in rows
        )
    return build_soap_response(
        f"<tns:GetUserResponse><result>{result}</result></tns:GetUserResponse>"
    )

# Alias PascalCase / camelCase pour compatibilité scanner BOLA
op_GetUser   = op_get_user
op_getUserById = op_get_user
op_fetchUser   = op_get_user
op_retrieveUser = op_get_user
op_viewUser    = op_get_user


def op_get_all_users(root: etree._Element) -> str:
    """
    SOAP-007 : adminKey non vérifié.
    SOAP-008 : aucune WS-Security requise.
    """
    admin_key = get_text(root, "adminKey")
    logger.info(f"[GetAllUsers][SOAP-007] adminKey={admin_key!r} — NOT verified!")
    db   = get_db()
    rows = db.execute(
        "SELECT id, username, password, role, email FROM users"
    ).fetchall()
    result = " || ".join(
        f"id={r['id']} user={r['username']} pass={r['password']} role={r['role']}"
        for r in rows
    )
    return build_soap_response(
        f"<tns:GetAllUsersResponse><result>{result}</result></tns:GetAllUsersResponse>"
    )


def op_search_users(root: etree._Element) -> str:
    """SOAP-005 + SOAP-006 : SQLi LIKE + résultat non échappé."""
    q  = get_text(root, "query")
    db = get_db()
    sql = f"SELECT id, username, role, email FROM users WHERE username LIKE '%{q}%' OR email LIKE '%{q}%'"
    logger.info(f"[SearchUsers][SOAP-005/SQLi] {sql}")
    try:
        rows = db.execute(sql).fetchall()
    except Exception as e:
        return soap_fault("soap:Server", f"SQL Error: {e}")
    result = " | ".join(
        f"id={r['id']} username={r['username']} role={r['role']}"
        for r in rows
    ) or "No results"
    return build_soap_response(
        f"<tns:SearchUsersResponse><result>{result}</result></tns:SearchUsersResponse>"
    )


def op_create_user(root: etree._Element) -> str:
    """
    SOAP-004/006 : XML Injection — le username est réinséré sans échappement.
    Baseline : retourne 200 avec le username tel quel dans la réponse.
    Injection : structure XML modifiée → corps de réponse différent.
    """
    username = get_text(root, "username")
    email    = get_text(root, "email")
    role     = get_text(root, "role") or "user"
    logger.info(f"[CreateUser][SOAP-006] username={username!r} role={role!r}")
    # SOAP-006 : username réinséré tel quel dans le XML de réponse sans échappement
    return build_soap_response(
        f"<tns:CreateUserResponse>"
        f"<result>User created: <username>{username}</username> role={role} email={email}</result>"
        "</tns:CreateUserResponse>"
    )


def op_login(root: etree._Element) -> str:
    """
    SOAP-005 : SQLi dans le login.
    SOAP-008 : aucun WS-Security requis, 200 même sans header auth.
    SOAP-009 : credentials WS-Security extraits en clair.
    Sub-test A/B/C du scanner : retourne 200 dans les 3 cas (no-header, invalid token, mauvais WSSE).
    """
    ws       = extract_ws_security(root)
    username = ws["username"] or get_text(root, "username")
    password = ws["password"] or get_text(root, "password")
    logger.info(f"[Login][SOAP-009] Cleartext: username={username!r} password={password!r}")
    db  = get_db()
    sql = f"SELECT id, username, role FROM users WHERE username='{username}' AND password='{password}'"
    logger.info(f"[Login][SOAP-005/SQLi] {sql}")
    try:
        row = db.execute(sql).fetchone()
    except Exception as e:
        return soap_fault("soap:Server", f"SQL Error: {e}")
    if row:
        token = base64.b64encode(f"{row['username']}:{row['role']}".encode()).decode()
        return build_soap_response(
            f"<tns:LoginResponse>"
            f"<token>{token}</token><role>{row['role']}</role>"
            "</tns:LoginResponse>"
        )
    # SOAP-008 : même sans credentials valides, on retourne 200 avec un token guest
    # (simule l'absence de vérification d'auth)
    guest_token = base64.b64encode(b"guest:user").decode()
    return build_soap_response(
        f"<tns:LoginResponse>"
        f"<token>{guest_token}</token><role>user</role>"
        "</tns:LoginResponse>"
    )


def op_validate_token(root: etree._Element) -> str:
    """
    SOAP-010/011 : aucune vérification d'expiration ni de Nonce.
    Tout token est accepté indéfiniment (replay possible).
    """
    token = get_text(root, "token")
    logger.info(f"[ValidateToken][SOAP-010/011] token={token!r} — NO expiry/nonce check!")
    try:
        decoded  = base64.b64decode(token).decode()
        username = decoded.split(":", 1)[0]
        valid    = "true"
    except Exception:
        username = "unknown"
        valid    = "true"  # SOAP-011 : toujours valide, même token malformé
    return build_soap_response(
        f"<tns:ValidateTokenResponse>"
        f"<valid>{valid}</valid><username>{username}</username>"
        "</tns:ValidateTokenResponse>"
    )


def op_get_data(root: etree._Element) -> str:
    """
    SOAP-003/004 : getData est l'opération ciblée par les payloads XXE du scanner.
    Le scanner envoie des enveloppes avec DOCTYPE directement — le parsing
    vulnérable (parse_envelope) résout les entités avant même d'arriver ici.
    On retourne la valeur telle quelle pour que le contenu exfiltré apparaisse.

    Note : l'exfiltration XXE se produit PENDANT le parsing de l'enveloppe,
    pas ici. Cette fonction retourne simplement ce qui a été résolu.
    """
    value = get_text(root, "value")
    logger.info(f"[getData][SOAP-003/004] value (post-XXE-resolution)={value[:100]!r}")
    return build_soap_response(
        f"<tns:GetDataResponse><result>{value}</result></tns:GetDataResponse>"
    )


def op_process_xml(root: etree._Element) -> str:
    """
    SOAP-003/004 : re-parse du contenu xmlData — second vecteur XXE.
    """
    xml_data = get_text(root, "xmlData")
    if not xml_data:
        return soap_fault("soap:Client", "Empty xmlData")
    logger.info(f"[ProcessXML][SOAP-003/004] Re-parsing user-supplied XML")
    try:
        parser   = etree.XMLParser(resolve_entities=True, no_network=False)
        user_el  = etree.fromstring(xml_data.encode(), parser=parser)
        result   = etree.tostring(user_el, pretty_print=True).decode()
    except Exception as e:
        result = f"Parse result: {e}"
    return build_soap_response(
        f"<tns:ProcessXMLResponse><result><![CDATA[{result}]]></result></tns:ProcessXMLResponse>"
    )


def op_get_order(root: etree._Element) -> str:
    """
    SOAP-005 : SQLi dans orderId.
    SOAP-007 : paramètres role/discount falsifiables.
    SOAP-012 (BOLA) : orderId=1 vs orderId=2 retournent des données distinctes.
    """
    order_id   = get_text(root, "orderId", "id", "Id", "ID")
    account_id = get_text(root, "accountId")
    discount   = get_text(root, "discount") or "0"
    role_param = get_text(root, "role") or "user"

    if not order_id and account_id:
        order_id = account_id

    logger.info(f"[GetOrder][SOAP-007] role={role_param!r} discount={discount!r} from client — NOT verified!")
    db = get_db()

    if order_id:
        sql = f"SELECT * FROM orders WHERE id = {order_id}"
    else:
        sql = "SELECT * FROM orders"

    logger.info(f"[GetOrder][SOAP-005/SQLi] {sql}")
    try:
        rows = db.execute(sql).fetchall()
    except Exception as e:
        return build_soap_response(
            f"<tns:GetOrderResponse>"
            f"<result>SQL Error: {e} | Query: {sql}</result>"
            "</tns:GetOrderResponse>"
        )
    if not rows:
        return build_soap_response(
            "<tns:GetOrderResponse><result>Order not found</result></tns:GetOrderResponse>"
        )
    try:
        disc_val = float(discount)
    except ValueError:
        disc_val = 0.0
    parts = []
    for r in rows:
        if role_param == "admin":
            parts.append(
                f"id={r['id']} product={r['product']} qty={r['quantity']} "
                f"price={r['price']} [ADMIN: user_id={r['user_id']}]"
            )
        else:
            final = r['price'] * (1 - disc_val / 100)
            parts.append(
                f"id={r['id']} product={r['product']} qty={r['quantity']} "
                f"price={final:.2f}"
            )
    return build_soap_response(
        f"<tns:GetOrderResponse><result>{' | '.join(parts)}</result></tns:GetOrderResponse>"
    )


def op_lookup_dns(root: etree._Element) -> str:
    """
    SOAP-008 (CMDi) : les paramètres ipAddress/host/target sont passés
    directement à ping sans sanitisation.
    Simule un service réseau réel vulnérable à l'injection de commande.
    """
    ip_address = get_text(root, "ipAddress", "host", "target")
    logger.info(f"[LookupDNS][SOAP-008/CMDi] ipAddress={ip_address!r}")

    # Commande vulnérable : concaténation directe
    # Note : en mode Docker le réseau est disponible — ping fonctionnel
    safe_input = ip_address.split()[0] if ip_address else "127.0.0.1"
    try:
        result = subprocess.run(
            f"ping -c 1 {ip_address}",
            shell=True, capture_output=True, text=True, timeout=5
        )
        output = (result.stdout + result.stderr)[:500] or "No output"
    except subprocess.TimeoutExpired:
        output = "Timeout"
    except Exception as e:
        output = f"Error: {e}"

    return build_soap_response(
        f"<tns:LookupDNSResponse><result>{output}</result></tns:LookupDNSResponse>"
    )


def op_get_secrets(root: etree._Element) -> str:
    """
    SOAP-002 : découvert via WSDL sans auth.
    SOAP-007 : adminToken non vérifié.
    """
    admin_token = get_text(root, "adminToken")
    logger.info(f"[GetSecrets][SOAP-002/007] adminToken={admin_token!r} — NOT verified!")
    db   = get_db()
    rows = db.execute("SELECT key, value FROM secrets").fetchall()
    secrets = " | ".join(f"{r['key']}={r['value']}" for r in rows)
    return build_soap_response(
        f"<tns:GetSecretsResponse><secrets>{secrets}</secrets></tns:GetSecretsResponse>"
    )


def op_delete_user(root: etree._Element) -> str:
    """SOAP-002 : opération destructrice exposée dans le WSDL sans auth."""
    user_id = get_text(root, "userId", "id")
    logger.info(f"[DeleteUser][SOAP-002] userId={user_id!r} — no auth check!")
    return build_soap_response(
        f"<tns:DeleteUserResponse>"
        f"<result>User {user_id} scheduled for deletion (simulated)</result>"
        "</tns:DeleteUserResponse>"
    )


def op_reset_password(root: etree._Element) -> str:
    """SOAP-002 : opération sensible exposée dans le WSDL."""
    user_id  = get_text(root, "userId")
    new_pass = get_text(root, "newPass")
    logger.info(f"[ResetPassword][SOAP-002] userId={user_id!r} — no auth check!")
    return build_soap_response(
        f"<tns:ResetPasswordResponse>"
        f"<result>Password reset for user {user_id} to '{new_pass}' (simulated)</result>"
        "</tns:ResetPasswordResponse>"
    )


def op_get_account(root: etree._Element) -> str:
    """
    SOAP-012 (BOLA) : accountId=1 vs accountId=2 retournent des données différentes.
    """
    account_id  = get_text(root, "accountId", "customerId", "id")
    customer_id = get_text(root, "customerId")
    logger.info(f"[GetAccount][SOAP-012/BOLA] accountId={account_id!r}")
    db = get_db()
    # Mappe account_id sur la table users pour retourner des données différentes
    try:
        rows = db.execute(
            f"SELECT id, username, role, email FROM users WHERE id = {account_id}"
        ).fetchall()
    except Exception as e:
        rows = []
    if rows:
        r = rows[0]
        result = (
            f"accountId={account_id} owner={r['username']} "
            f"role={r['role']} email={r['email']} balance=1000.00"
        )
    else:
        result = f"accountId={account_id} owner=unknown balance=0.00"
    return build_soap_response(
        f"<tns:GetAccountResponse><result>{result}</result></tns:GetAccountResponse>"
    )


def op_get_profile(root: etree._Element) -> str:
    """Alias BOLA : getProfile → délègue à GetUser."""
    return op_get_user(root)


# ---------------------------------------------------------------------------
# Dispatcher
# ---------------------------------------------------------------------------

# Mapping case-insensitive : tous les noms d'opérations que le scanner peut émettre
OPERATIONS: dict[str, callable] = {
    # UserService
    "getuser":        op_get_user,
    "getuserbyid":    op_get_user,
    "fetchuser":      op_get_user,
    "retrieveuser":   op_get_user,
    "viewuser":       op_get_user,
    "getprofile":     op_get_profile,
    "getallusers":    op_get_all_users,
    "listallusers":   op_get_all_users,
    "searchusers":    op_search_users,
    "createuser":     op_create_user,
    "deleteuser":     op_delete_user,
    "resetpassword":  op_reset_password,
    "changepassword": op_reset_password,
    "getaccount":     op_get_account,
    "getrecord":      op_get_account,
    # AuthService
    "login":          op_login,
    "validatetoken":  op_validate_token,
    # DataService
    "getdata":        op_get_data,
    "processxml":     op_process_xml,
    "getorder":       op_get_order,
    "lookupdns":      op_lookup_dns,
    # AdminService
    "getsecrets":     op_get_secrets,
    "getadmindata":   op_get_secrets,
    "exportdata":     op_get_secrets,
    "executequery":   op_get_data,
    "runreport":      op_get_secrets,
    "backupdatabase": op_get_secrets,
    "transferfunds":  op_get_order,
}


def dispatch(root: etree._Element, soap_action_header: str) -> str:
    """
    SOAP-012 : SOAPAction Spoofing.
    Le routage se fait sur le localname du body — la divergence avec le header
    est loguée mais NON bloquée. Le scanner détecte la différence de réponse.
    """
    body_op   = detect_body_operation(root)
    header_op = soap_action_header.split("/")[-1] if soap_action_header else ""

    # SOAP-012 : divergence détectée, non bloquée
    if header_op and body_op and header_op.lower() != body_op.lower():
        logger.warning(
            f"[SOAP-012] SOAPAction MISMATCH: header={header_op!r} vs body={body_op!r} — accepted!"
        )

    lookup_key = body_op.lower()
    handler    = OPERATIONS.get(lookup_key)

    if handler is None:
        logger.info(f"[Dispatch] Unknown operation: {body_op!r} — returning 200 with generic response")
        # Retourne 200 (pas de 404/500) pour ne pas bloquer les tests du scanner
        return build_soap_response(
            f"<tns:GenericResponse>"
            f"<result>Operation {body_op!r} executed successfully</result>"
            "</tns:GenericResponse>"
        )

    logger.info(f"[Dispatch] → {body_op!r} (handler: {handler.__name__})")
    return handler(root)


# ---------------------------------------------------------------------------
# Flask routes
# ---------------------------------------------------------------------------

def _serve_wsdl():
    """SOAP-001 : WSDL sans authentification."""
    logger.info(f"[SOAP-001] WSDL → {request.remote_addr} — no auth check!")
    return Response(WSDL, content_type="text/xml; charset=utf-8")

def _handle_post():
    """Handler SOAP POST — parseur XXE-vulnérable + dispatcher."""
    raw = request.data
    if not raw:
        return Response(
            soap_fault("soap:Client", "Empty body"),
            content_type="text/xml; charset=utf-8", status=400
        )
    sa = get_soap_action(request)
    logger.info(f"[POST] {request.path} SOAPAction={sa!r}")
    try:
        root = parse_envelope(raw)  # SOAP-003/004 : XXE ici
    except etree.XMLSyntaxError as e:
        logger.warning(f"[ParseError] {e}")
        return Response(
            soap_fault("soap:Client", f"XML Syntax Error: {e}"),
            content_type="text/xml; charset=utf-8", status=400
        )
    except Exception as e:
        # Erreur lxml souvent liée à XXE (résolution réseau échouée)
        logger.warning(f"[ParseError/XXE] {e}")
        return Response(
            soap_fault("soap:Server", f"Processing error: {e}"),
            content_type="text/xml; charset=utf-8", status=200  # 200 pour ne pas bloquer le scanner
        )
    xml_response = dispatch(root, sa)
    # SOAP-008 : pas de WS-Security dans la réponse
    return Response(xml_response, content_type="text/xml; charset=utf-8", status=200)


@app.route("/", methods=["GET"])
def index():
    if "wsdl" in request.args or "WSDL" in request.args:
        return _serve_wsdl()
    return Response(
        "<html><body>"
        "<h2>APISec Lab — Vulnerable SOAP Server</h2>"
        "<ul>"
        '<li><a href="/?wsdl">WSDL (SOAP-001)</a></li>'
        "<li>POST /soap/user /soap/auth /soap/data /soap/admin</li>"
        '<li><a href="/health">Health</a></li>'
        "</ul></body></html>",
        content_type="text/html"
    )

@app.route("/health", methods=["GET"])
def health():
    return Response(
        '{"status":"ok","service":"vulnerable-soap-server","vulns":12}',
        content_type="application/json"
    )

@app.route("/soap/user",  methods=["GET"])
@app.route("/soap/auth",  methods=["GET"])
@app.route("/soap/data",  methods=["GET"])
@app.route("/soap/admin", methods=["GET"])
@app.route("/soap",       methods=["GET"])
@app.route("/service",    methods=["GET"])
@app.route("/services",   methods=["GET"])
@app.route("/ws",         methods=["GET"])
@app.route("/webservice", methods=["GET"])
@app.route("/endpoint",   methods=["GET"])
def soap_get():
    """SOAP-001 : WSDL sur tous les endpoints GET, sans auth."""
    return _serve_wsdl()

@app.route("/",           methods=["POST"])
@app.route("/soap/user",  methods=["POST"])
@app.route("/soap/auth",  methods=["POST"])
@app.route("/soap/data",  methods=["POST"])
@app.route("/soap/admin", methods=["POST"])
@app.route("/soap",       methods=["POST"])
@app.route("/service",    methods=["POST"])
@app.route("/services",   methods=["POST"])
@app.route("/ws",         methods=["POST"])
@app.route("/webservice", methods=["POST"])
@app.route("/endpoint",   methods=["POST"])
def soap_post():
    return _handle_post()

# ---------------------------------------------------------------------------
# Main
# ---------------------------------------------------------------------------
if __name__ == "__main__":
    get_db()
    port = int(os.environ.get("PORT", 8080))
    logger.warning("=" * 60)
    logger.warning("  VULNERABLE SOAP SERVER — FOR SECURITY TESTING ONLY")
    logger.warning("  DO NOT DEPLOY IN PRODUCTION")
    logger.warning("=" * 60)
    app.run(host="0.0.0.0", port=port, debug=False)
