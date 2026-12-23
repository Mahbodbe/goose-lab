<?xml version="1.0" encoding="UTF-8"?>
<SCL xmlns="http://www.iec.ch/61850/2003/SCL" version="2007" revision="B">
  <Header id="goose-lab-sample" version="1" />

  <Communication>
    <SubNetwork name="StationBus" type="8-MMS">
      <ConnectedAP iedName="IED_PROT_1" apName="AP1">
        <GSE ldInst="LD0" cbName="gcbTrip">
          <Address>
            <P type="MAC-Address">01-0C-CD-01-00-01</P>
            <P type="APPID">0001</P>
            <P type="VLAN-ID">100</P>
          </Address>
        </GSE>
      </ConnectedAP>

      <ConnectedAP iedName="IED_BREAKER_1" apName="AP1">
        <GSE ldInst="LD0" cbName="gcbStatus">
          <Address>
            <P type="MAC-Address">01-0C-CD-01-00-02</P>
            <P type="APPID">0002</P>
            <P type="VLAN-ID">100</P>
          </Address>
        </GSE>
      </ConnectedAP>
    </SubNetwork>
  </Communication>

  <IED name="IED_PROT_1" type="ProtectionRelay">
    <AccessPoint name="AP1">
      <Server>
        <LDevice inst="LD0">
          <LN0 lnClass="LLN0" inst="" lnType="LLN0_Type">
            <GSEControl name="gcbTrip" datSet="dsTrip" appID="PROT1_TRIP" />
          </LN0>
        </LDevice>
      </Server>
    </AccessPoint>
  </IED>

  <IED name="IED_BREAKER_1" type="BreakerController">
    <AccessPoint name="AP1">
      <Server>
        <LDevice inst="LD0">
          <LN0 lnClass="LLN0" inst="" lnType="LLN0_Type">
            <GSEControl name="gcbStatus" datSet="dsStatus" appID="BRK1_STATUS" />
            <Inputs>
              <ExtRef iedName="IED_PROT_1" ldInst="LD0" lnClass="PTRC" doName="Tr" daName="general" srcLDInst="LD0" srcCBName="gcbTrip" />
            </Inputs>
          </LN0>
        </LDevice>
      </Server>
    </AccessPoint>
  </IED>

  <IED name="IED_BREAKER_2" type="BreakerController">
    <AccessPoint name="AP1">
      <Server>
        <LDevice inst="LD0">
          <LN0 lnClass="LLN0" inst="" lnType="LLN0_Type">
            <Inputs>
              <ExtRef iedName="IED_PROT_1" ldInst="LD0" lnClass="PTRC" doName="Tr" daName="general" srcLDInst="LD0" srcCBName="gcbTrip" />
            </Inputs>
          </LN0>
        </LDevice>
      </Server>
    </AccessPoint>
  </IED>

  <IED name="IED_SCADA" type="Gateway">
    <AccessPoint name="AP1">
      <Server>
        <LDevice inst="LD0">
          <LN0 lnClass="LLN0" inst="" lnType="LLN0_Type">
            <Inputs>
              <ExtRef iedName="IED_PROT_1" ldInst="LD0" lnClass="PTRC" doName="Tr" daName="general" srcLDInst="LD0" srcCBName="gcbTrip" />
              <ExtRef iedName="IED_BREAKER_1" ldInst="LD0" lnClass="XCBR" doName="Pos" daName="stVal" srcLDInst="LD0" srcCBName="gcbStatus" />
            </Inputs>
          </LN0>
        </LDevice>
      </Server>
    </AccessPoint>
  </IED>
</SCL>
