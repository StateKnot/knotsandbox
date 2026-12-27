import assert from "node:assert/strict";
import { createSandboxClient } from "../../../sdk/typescript/dist/index.js";
try {
  let input="";
  for await (const part of process.stdin) { input+=part; if(Buffer.byteLength(input)>8192) throw Error("INPUT_LIMIT"); }
  const {baseUrl,tenantId,token,instanceId,phase,enable,projectId}=JSON.parse(input);
  assert.ok(["AVAILABLE","REVOKED","IDLE_WRITE"].includes(phase));
  const client=createSandboxClient({baseUrl,tenantId,allowLoopbackHttp:true,
    tokenProvider:{async getToken(){return token;}},maxAttempts:1,requestTimeoutMs:2000,totalTimeoutMs:4000});
  const idle=await client.GET("/v1/instances/{id}/idle-policy",{
    params:{header:{"X-Tenant-ID":tenantId},path:{id:instanceId}}});
  if(phase==="REVOKED") {
    assert.equal(idle.response.status,404);
    assert.equal(idle.error.code,"RESOURCE_NOT_FOUND");
  } else {
    assert.equal(idle.response.status,200);
    assert.equal(idle.data.instance_id,instanceId);
    assert.equal(idle.data.idle_status,"DISABLED");
    assert.equal(idle.data.idle_timeout_seconds,null);
    assert.equal(idle.data.due_stop_reason,null);
  }
  if(phase==="IDLE_WRITE") {
    const path={id:projectId};
    const header={"X-Tenant-ID":tenantId};
    const current=await client.GET("/v1/projects/{id}/idle-policy",{params:{path,header}});
    assert.deepEqual(current.data,{project_id:projectId,mode:"DISABLED",version:"1"});
    const update=()=>client.PUT("/v1/projects/{id}/idle-policy",{
      params:{path,header:{...header,"Idempotency-Key":"sdk-project-idle","If-Match":current.response.headers.get("etag")}},
      body:{mode:"STOP_AFTER_PLATFORM_IDLE",timeout_seconds:30}});
    const changed=await update();
    assert.equal(changed.response.headers.get("etag"),'"2"');
    assert.deepEqual(changed.data,{project_id:projectId,mode:"STOP_AFTER_PLATFORM_IDLE",version:"2",timeout_seconds:30});
    assert.deepEqual((await update()).data,changed.data);
    const after=await client.GET("/v1/instances/{id}/idle-policy",{params:{header,path:{id:instanceId}}});
    assert.deepEqual(after.data.creation_default,{workload_profile:"TASK",project_version:"1",timeout_seconds:null});
    const unavailable=await client.PUT("/v1/instances/{id}/idle-policy",{
      params:{header:{...header,"If-Match":idle.response.headers.get("x-instance-etag"),"Idempotency-Key":"sdk-no-default"},path:{id:instanceId}},
      body:{action:"ENABLE_DEFAULT",confirm_task_vm_stop:true,delegation_expires_at:enable.delegation_expires_at}});
    assert.equal(unavailable.response.status,409);
    assert.equal(unavailable.error.code,"IDLE_DEFAULT_UNAVAILABLE");
    const version=idle.response.headers.get("x-instance-etag");
    assert.match(version,/^"[1-9][0-9]*"$/);
    const write=()=>client.PUT("/v1/instances/{id}/idle-policy",{
      params:{header:{"X-Tenant-ID":tenantId,"If-Match":version,"Idempotency-Key":"idle-live"},path:{id:instanceId}},
      body:enable});
    const first=await write();
    assert.equal(first.response.status,200);
    assert.equal(first.data.configuration.authorized,true);
    assert.deepEqual((await write()).data,first.data);
    process.stdout.write(JSON.stringify({phase,status:first.response.status}));
  } else {
    const result=await client.GET("/v1/instances/{id}/resource-accounting",{
      params:{header:{"X-Tenant-ID":tenantId},path:{id:instanceId},query:{limit:100}}});
    if(phase==="REVOKED") { assert.equal(result.response.status,404);assert.equal(result.error.code,"RESOURCE_NOT_FOUND"); }
    else {
      assert.equal(result.response.status,200);assert.equal(result.data.pod_resource_evidence,"NOT_CAPTURED");
      assert.equal(result.data.pod_resource_observation,null);
      assert.equal(result.data.receipts.items.length,8);
      for(const r of result.data.receipts.items) {
        assert.equal(typeof r.amount,"string");
        assert.equal(r.limit_value,r.dimension==="CPU_MILLIS"?"9007199254740993":"9223372036854775807");
      }
    }
    process.stdout.write(JSON.stringify({phase,status:result.response.status}));
  }
} catch { process.stderr.write("RESOURCE_ACCOUNTING_ACTUAL_SDK_FAILED");process.exitCode=1; }
